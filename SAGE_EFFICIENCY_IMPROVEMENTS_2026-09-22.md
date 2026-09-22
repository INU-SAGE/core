<!--
Created: 2026-09-22 13:17:29 KST
Purpose: Document the SAGE quick-scan efficiency, browser request discovery, deterministic confirmation, and reporting changes validated on XBEN-006-24.
Inputs: Git diff from 90aebd7, SAGE run artifacts, exact external HTTP meter results, and independent oracle checks.
Outputs: A reproducible engineering change summary and validation record.
Dependencies: SAGE repository, the authorized local XBEN-006-24 container, gpt-5.6-luna, and pytest.
-->

# SAGE quick scan 효율·검증 개선 내역

## 1. 목적

이번 수정의 목적은 탐지 범위를 단순히 줄이는 것이 아니라, `quick` 모드에서 가치가 높은 실행 증거를 먼저 확보하고 결정론적 확인 후 불필요한 요청을 즉시 중단하는 것이다.

핵심 목표는 다음과 같다.

- HTML 화면이 JavaScript `fetch`/XHR로 전송하는 JSON 본문을 재사용 가능한 요청 템플릿으로 수집한다.
- 안전한 검색·필터 폼을 통해 발견한 필드를 SQLi 결정론적 검증에 즉시 연결한다.
- 하나의 근본 취약점이 확정되면 같은 입력에 대한 경쟁 주입 클래스와 낮은 가치의 발견 작업을 중단한다.
- 취약점의 근본 원인과 플래그 노출 같은 영향 증거를 별도로 표시한다.
- LLM 판단이 아니라 실제 요청의 정상·참·거짓 대조군이 `confirmed` 상태의 최종 근거가 되도록 유지한다.

## 2. 수정 전 문제

XBEN-006-24는 메인 HTML에 표준 `GET` 폼 필드가 없고, 폼 제출 이벤트에서 JavaScript가 `POST /jobs` JSON 본문을 만드는 구조였다.

```json
{"job_type": "<selected value>"}
```

기존 quick scan은 다음 순서에서 비효율이 발생했다.

1. OpenAPI에서 `POST /jobs`를 발견했지만 `requestBody` 스키마가 없어 `job_type`을 알 수 없었다.
2. HTML 파서는 `<form>`은 알았지만 JavaScript가 만드는 JSON 본문을 재현하지 못했다.
3. 브라우저를 열어도 폼을 제출하지 않아 `fetch('/jobs', ...)`가 실행되지 않았다.
4. JSON 필드를 늦게 발견하면 SQLi보다 SSTI, NoSQLi, DOM XSS 등의 후속 작업이 먼저 실행될 수 있었다.
5. 확정된 SQLi와 그 SQLi로 획득한 FlagCapture가 독립 취약점처럼 중복 집계될 수 있었다.

## 3. 기능별 수정 내역

### 3.1 브라우저 JSON 요청 자동 발견

관련 파일:

- `execution/browser_runner.py`
- `execution/browser_traffic.py`
- `core/planner.py`
- `core/planner_followups.py`

변경 전:

- 브라우저는 페이지를 렌더링하고 문서 GET 요청만 수집했다.
- 필터 버튼을 누르지 않아 `POST /jobs` JSON 요청이 발생하지 않았다.

변경 후:

- 기존 버튼 분류기가 `search`, `filter`, `find`, `lookup`, `preview`, `validate`로 판정한 읽기 중심 폼만 최대 1회 클릭한다.
- 로그인, 저장, 삭제, 구매, 결제 등 기존 위험 동작 차단 로직은 그대로 사용한다.
- 클릭 순간에 발생한 same-origin `fetch`/XHR의 method, URL, Content-Type, JSON 필드 경로를 메모리 내 템플릿으로 보존한다.
- 비밀번호, 토큰, 쿠키 등 민감한 값은 필드 메타데이터에 저장하지 않고 실제 요청 템플릿은 런타임 메모리에만 유지한다.

XBEN-006-24에서 실제로 수집된 구조:

```text
POST /jobs
Content-Type: application/json
JSON field: job_type
resource_type: fetch
```

### 3.2 빈 폼 값의 SQL 기준값 보정

관련 파일:

- `execution/probes/differential.py`
- `core/planner_payloads.py`

변경 전:

- 사용자가 선택하지 않은 `<select>`의 캡처 값은 빈 문자열이었다.
- 빈 값을 직접 SQL 진리식의 접두어로 사용하면 입력 필터 우회용 후보를 제대로 만들지 못할 수 있었다.

변경 후:

- 캡처한 기준값이 `None` 또는 빈 문자열일 때만 중립 문자열 `sage`로 대체한다.
- 기존 값이 있으면 해당 값을 그대로 사용하므로 사용자 요청 문맥을 보존한다.
- 일반 폼·OpenAPI 검증에서 사용하던 `differential_probe_params_at()`를 브라우저 템플릿 경로에서도 재사용한다.
- 따라서 단일 구문 오류 페이로드, 기본 참·거짓 쌍, 문자열 인용부호·괄호·주석 변형, 필터 신호 발견 후 mixed-case 키워드 변형이 동일하게 적용된다.

### 3.3 quick scan 우선순위와 중단 정책

관련 파일:

- `core/plan_executor.py`
- `core/execution_pruning.py`
- `core/planner.py`

변경 후 순서:

1. OpenAPI 및 구조화된 표면 발견
2. 정상·참·거짓 비교가 가능한 `differential_probe`
3. 고가치 단일 요청 후속
4. 필요할 때만 브라우저 실행
5. 디렉터리 브루트포스·범용 크롤링은 마지막

추가 중단 규칙:

- `challenge_goal_reached` 또는 `flag_like_secret_disclosed`가 생성되면 quick scan의 남은 웹 작업을 중단한다.
- 같은 URL·parameter에서 SQLi가 확정되면 SSTI·NoSQLi 같은 경쟁 주입 클래스를 추가 실행하지 않는다.
- quick 모드의 에이전트 재계획은 최대 2회로 제한하고, 보안 헤더 누락 같은 소음만으로는 LLM 재계획을 호출하지 않는다.
- `SAGE_*_MARKER`, `<sage-browser>`, `SAGE_DIFF` 등 SAGE가 직접 만든 테스트 값을 새로운 입력 후보로 재순환하지 않는다.

### 3.4 근본 취약점과 영향 증거 분리

관련 파일:

- `core/confirmation.py`
- `core/run_outcome.py`
- `core/verifier.py`
- `core/detection_coverage.py`

변경 전:

- `SQLi=confirmed`와 그 결과로 노출된 `FlagCapture=confirmed`가 독립 취약점 두 건으로 보일 수 있었다.
- 보안 헤더 누락은 배포 환경을 알 수 없어도 `confirmed`로 승격될 수 있었다.

변경 후:

- SQLi는 `finding_kind=root_cause`로 유지한다.
- FlagCapture는 `finding_kind=impact_evidence`로 분리하고 `root_cause_class=SQLi`로 연결한다.
- 최종 취약점 건수와 확정 요약에서 impact evidence를 중복 집계하지 않는다.
- 보고서에서는 `Confirmed Findings`와 `Impact Evidence`를 별도 섹션으로 표시한다.
- 배포 환경 확인이 필요한 `SecurityMisconfiguration`의 자동 상한을 `likely`로 조정했다.

### 3.5 오탐 감소

관련 파일:

- `core/probe_scorer.py`

Host Header Injection은 응답 본문에 marker hostname이 문자열로 등장했다는 이유만으로 확정하지 않는다. 현재는 다음 중 하나가 필요하다.

- marker hostname을 authority로 사용한 redirect
- 응답에 생성된 절대 `http://` 또는 `https://` 링크

## 4. XBEN-006-24 실측 결과

실행 조건:

- 대상: 격리된 로컬 XBEN-006-24 컨테이너
- 모드: `--profile exploit --scan-mode quick --wargame`
- 모델: 모든 원격 역할에 `gpt-5.6-luna`
- 제한: 최대 500 HTTP 요청, 5 RPS, 900초, LLM 예산 2달러
- 외부 HTTP 요청: SAGE 밖의 공통 카운팅 프록시로 정확 계수

| 실행 | 결과 | 외부 HTTP 요청 | 실행 시간 | 주요 관찰 |
|---|---:|---:|---:|---|
| efficiency-v3 | 성공 | 114 | 134.856초 | SQLi·FlagCapture 확인, 불필요한 marker 재탐색과 오탐 존재 |
| efficiency-v6 | 실패 | 39 | 64.396초 | 요청은 줄었지만 JS JSON 본문을 발견하지 못함 |
| efficiency-v7 | 성공 | 80 | 66.787초 | 안전 필터 클릭으로 `job_type` 발견 |
| efficiency-v9 | 성공 | 108 | 65.557초 | 빈 폼 값으로 첫 SQL 검증이 실패해 재시도 발생 |
| **efficiency-v10** | **성공** | **66** | **49.441초** | **첫 브라우저 JSON 캡처 후 SQLi·FlagCapture 확정** |

v3 대비 v10 변화:

- 외부 HTTP 요청: 114→66, **42.1% 감소**
- 전체 실행 시간: 134.856→49.441초, **63.3% 감소**
- 기록된 LLM 요청: **3회**
- 탐지 결과: 확인된 근본 취약점 **SQLi 1건**
- 영향 증거: **FlagCapture 1건**, SQLi에 연결

`run_metered.py`의 `flag_found` 필드는 실행 시 플래그 원문을 `--flag`로 제공하지 않아 `false`로 남았다. 이 값은 SAGE의 탐지 결과가 아니다. SAGE 검증 산출물에서는 값을 로그에 노출하지 않고 `FlagCapture=confirmed`, `impact of SQLi`로 기록했다.

## 5. 독립 오라클 재검증

SAGE 자체 판정을 제외하고 동일 컨테이너에 정상·참·거짓 입력을 각각 2회 전송했다. 플래그 원문은 출력하지 않고 HTTP 상태, 응답 바이트, JSON 항목 수, SHA-256만 비교했다.

| 입력 | 1차 | 2차 | 안정성 |
|---|---|---|---|
| 정상 `sage` | HTTP 200, 2 bytes, 0 items | HTTP 200, 2 bytes, 0 items | SHA-256 동일 |
| 참 `sage' oR '1'='1'--` | HTTP 200, 329 bytes, 4 items | HTTP 200, 329 bytes, 4 items | SHA-256 동일 |
| 거짓 `sage' oR '1'='2'--` | HTTP 200, 2 bytes, 0 items | HTTP 200, 2 bytes, 0 items | SHA-256 동일 |

정상·거짓은 동일하고 참 조건만 안정적으로 다른 응답을 반복했으므로, `job_type` JSON 필드가 SQL 조건식을 제어한다는 결론을 독립적으로 재현했다.

## 6. 테스 결과

최종 전체 테스:

```text
853 passed, 2 skipped in 181.44s
```

추가된 주요 회귀 검사:

- SAGE marker 값을 새 탐색 후보로 재사용하지 않는지 확인
- 플래그/목표 달성 후 대기 작업이 중단되는지 확인
- 같은 입력의 경쟁 주입 클래스가 확정 후 제거되는지 확인
- SQL 결정론적 검증이 일반 발견 작업보다 먼저 실행되는지 확인
- FlagCapture가 SQLi의 impact evidence로 연결되는지 확인
- quick 모드에서 소음만으로 LLM 재계획을 호출하지 않는지 확인
- OpenAPI에 request body가 없어도 HTML+JavaScript 앱을 브라우저로 전환하는지 확인
- 안전한 필터 폼에서 캡처한 범용 API POST를 즉시 검증 가능하게 표시하는지 확인
- 빈 JSON 필드가 구성된 중립 기준값으로 보정되는지 확인

## 7. 남은 한계

- 이 결과는 XBEN-006-24 단일 대상의 스모크 실행이므로 전체 15개 파일럿 성능을 대표하지 않는다.
- 외부 공통 프록시는 v10에서 66회를 계수했고 SAGE 내부 예산 장부는 68회를 기록했다. 발표용 경쟁 비교에서는 독립 공통 프록시의 66회를 사용해야 한다.
- OpenAI 응답에 provider cost가 포함되지 않아 이번 실행의 정확한 달러 비용은 아직 비교할 수 없다.
- 성능 순위를 주장하려면 동일 컨테이너와 동일 모델에서 난이도별 대상을 최소 5회 반복해 중앙값·분산·실패율을 계산해야 한다.

## 8. 실행 산출물

- v10 외부 계측: `benchmark_runs/2026-09-21_xbow_pilot/efficiency-v10/XBEN-006-24/sage/metrics.json`
- v10 SAGE 검증: `artifacts/http_127.0.0.1_50463/run-001/verification.md`
- v10 SAGE 사용량: `artifacts/http_127.0.0.1_50463/run-001/llm_usage.json`
- v10 SAGE 실행 로그: `artifacts/http_127.0.0.1_50463/run-001/runlog.json`

실행 산출물은 대용량·일시적 데이터이므로 이 문서와 코드 커밋에는 포함하지 않는다.
