# SAGE 버그바운티 PoC 패키지 구현 진행사항

기록일: 2026-07-20

## 목표

SAGE가 취약점 후보만 표시하지 않고, 허가된 버그바운티/워게임 대상에서 다음 질문에 답할 수 있는
재현 패키지를 생성하도록 개선한다.

- 어떤 요청으로 검증했는가?
- 정상 요청과 테스트 요청은 어떻게 달랐는가?
- 취약점 유형에 맞는 결정적 성공 신호가 있었는가?
- 어떤 원본 evidence가 결론을 뒷받침하는가?
- 민감정보를 제거한 상태로 제출 가능한가?

## 이번 구현에서 완료한 사항

### 1. 취약점별 PoC recipe

범용 `sage_marker` 요청만 사용하던 경로를 다음과 같이 분리했다.

| 취약점 | execution tool | proof strategy | 안전 제한 |
|---|---|---|---|
| SQLi | `differential_probe` | baseline/true/false boolean oracle | 3요청, 문맥별 paired 안정성 확인 시 5요청, 데이터 추출 없음 |
| XSS | `dom_xss_probe` | 실제 브라우저 JavaScript marker 실행 | 단일 payload, 쿠키 탈취 없음 |
| SSRF | `oob_probe` | unique collaborator token callback | SSRF family 1개 |
| IDOR/AuthZ | `authz_probe` | 사용자 A/B/anonymous 비교 | test identity 최대 2개, credential 미기록 |
| SSTI | `ssti_probe` | unique arithmetic evaluation | payload 최대 2개 |
| NoSQLi | `nosqli_probe` | literal/$eq/$ne 3-way oracle | 3요청, 데이터 덤프 없음 |
| 기타 | `http_request` | generic marker diff | marker 반사만으로 confirmed 처리하지 않음 |

유형별 recipe 구현은 `sage/handoff/poc_exporter.py`에 있으며, orchestrator가 승인된 plan의
`execution_tool`과 `execution_params`를 실행한다.

### 2. 과대 판정 방지

- `diff_finding`과 `oob_finding`의 `status=confirmed`를 결정적 proof signal로 사용한다.
- 브라우저 로그에 marker 문자열이 단순히 출력된 것만으로 XSS confirmed 처리하지 않는다.
- generic marker가 응답에 보이더라도 결과는 `inconclusive`이며, 실제 취약점 확인으로 승격하지 않는다.
- fresh replay가 실패해도 이미 저장된 deterministic source evidence가 있으면 그 근거와 replay 제한을 함께 기록한다.

### 3. 제출용 artifact

자동 PoC가 실행되면 finding 디렉터리에 다음이 생성된다.

```text
artifacts/handoff/SAGE-FINDING-0001/
├── 01_candidate.md
├── 02_validation.md
├── 03_poc_plan.md
├── 04_poc_result.md
├── 05_bug_bounty_report.md
├── poc_bundle.json
├── reproduce.sh
└── evidence/
    ├── request_baseline.http
    ├── response_baseline.txt
    ├── request_test.http
    ├── response_test.txt
    ├── diff.txt
    ├── tool_observations.json
    ├── class_proof.json
    ├── source_evidence.json
    ├── browser_console.txt
    ├── browser_dom.html
    └── browser_execution.png
```

브라우저 전용 파일은 XSS가 실제로 실행되고 해당 evidence가 존재할 때 생성된다.

`05_bug_bounty_report.md`에는 제목, 자산/조건, 재현 단계, 요청, curl, 관찰 결과, impact,
evidence, 제한, remediation을 기록한다. CWE와 CVSS v3.1 vector 초안도 포함하지만 실제 프로그램
환경에 맞게 제출자가 재계산해야 한다.

### 4. 증거 품질

- SQLi/NoSQLi/IDOR 응답은 status, length, SHA-256 fingerprint를 구조화해 저장한다.
- 원본 body 전체를 불필요하게 복제하지 않아 개인정보/대량 데이터 수집을 줄인다.
- XSS는 console marker, bounded DOM, viewport screenshot을 남긴다.
- SSRF는 callback token, timestamp, method, path, remote 정보를 상관 분석한다.
- 기존 evidence record를 `source_evidence.json`에 함께 보존한다.

### 5. 마스킹

텍스트/JSON export에서 다음을 마스킹한다.

- Authorization/Bearer
- Cookie/Set-Cookie/session
- password/secret/API key/access token/refresh token/JWT
- URL query secret
- flag-like secret
- 중첩 dictionary의 민감 key 값

OOB 상관 분석용 token은 `oob_probe` evidence에서만 보존한다. 스크린샷은 optional OCR 마스킹을
적용하며, OCR이 없거나 탐지하지 못한 업무 데이터가 있을 수 있으므로 제출 전 사람이 다시 검토한다.

## 검증 결과

```text
취약점별 PoC/실행기 집중 테스트: 41 passed
SQLi source-proof 상속 집중 테스트: 25 passed in 0.18s
전체 회귀 테스트: 564 passed in 47.70s
git diff --check: passed
```

### Juice Shop 실환경 E2E 확인

로컬 Docker의 `bkimminich/juice-shop:latest`를 `127.0.0.1:3000`에 실행하고 실제 HTTP 요청으로
탐지부터 fresh PoC replay, 제출용 artifact 생성까지 확인했다.

```text
대상: GET /rest/products/search?q=apple
외부 벤치마크: confirmed recall 1.0, false positives 0, passed=true
baseline: HTTP 200, 921 bytes
true:     q=apple')) OR 1=1--, HTTP 200, 약 21.5 KB
false:    q=apple')) OR 1=2--, HTTP 200, 30 bytes
반복성:   true/false 각각 두 번 반복 시 각 응답 fingerprint 일치
SAGE 결과: SAGE-FINDING-0006, confirmed
```

첫 E2E 실행에서는 scanner가 확인한 문맥별 payload 대신 exporter가 범용 SQL payload를 새로 만들어
fresh replay가 실패했다. 이를 계기로 `BooleanInjection` evidence에 검증된 true/false pair와 반복
fingerprint를 보존하고, PoC exporter가 그 proof를 그대로 상속하도록 수정했다. 수정 후 E2E에서는
`boolean_response_oracle`이 새 요청으로 다시 확인되어 source evidence에 의존하지 않고 confirmed가 됐다.

생성 artifact:

- benchmark baseline: `artifacts/juice-shop-poc-baseline.json`
- 제출용 report: `artifacts/juice-shop-poc-20260720-v2/SAGE-FINDING-0006/05_bug_bounty_report.md`
- 구조화 proof: `artifacts/juice-shop-poc-20260720-v2/SAGE-FINDING-0006/evidence/class_proof.json`
- 독립 재현 script: `artifacts/juice-shop-poc-20260720-v2/SAGE-FINDING-0006/reproduce.sh`

독립 curl 재검증에서도 baseline/true/false가 분리됐다. Juice Shop의 전체 상품 응답은 요청 사이
10 bytes 정도 변할 수 있었지만, true 약 21.5 KB와 false 30 bytes의 차이가 반복되어 판정에는
영향이 없었다.

## 후속 개발 완료 — 실전 요청/랩/증거 파이프라인

### 캡처 요청 import

- `sage run-request`로 raw HTTP, curl, HAR 입력을 지원한다.
- Authorization/Cookie/body 원본은 메모리 request template에만 두며 plan/snapshot에는 저장하지 않는다.
- query, form, nested JSON/GraphQL variable, 숫자 path segment, 제한된 `X-*` header를 injection point로 만든다.
- HTML CSRF token refresh와 operator-owned A/B identity replay를 지원한다.

### 적응형 SQLi

- 숫자/작은따옴표/큰따옴표/중첩 괄호/comment 조합의 bounded grammar를 추가했다.
- 응답 오류에서 SQLite/MySQL/PostgreSQL/MSSQL/Oracle 힌트를 추론해 다음 후보 순서를 조정한다.
- `SELECT`, `UNION`, 데이터 변경문, delay 함수, 파일 접근을 금지하고 true/false의 인과 predicate만 바꾼다.
- generator/candidate/context/dialect/quote/parenthesis/comment 정보를 `lineage`로 저장한다.

### XSS/IDOR/SSRF

- XSS plan의 bounded browser action을 제출 PoC에 상속하고 submit-then-view stored XSS를 지원한다.
- IDOR는 알려진 volatile JSON field만 제거한 canonical hash와 값 없는 structural path diff를 남긴다.
- SSRF는 local listener뿐 아니라 poll API가 있는 external collaborator의 token callback도 자동 상관한다.

### 제출 증거와 triage

- 각 PoC에 response body를 넣지 않는 `session.sanitized.har`를 생성한다.
- raw/canonical SHA-256, status, length, 요청 label로 baseline/true/false 증명을 보존한다.
- OCR 기반 `browser_execution.redacted.png`와 마스킹 상태 metadata를 지원한다.
- `submission/index.md`는 confirmed finding만 중복 제거해 표시하고, 전체 상태는 `index.json`에 남긴다.

### Docker benchmark matrix

- `sage.evalkit.labctl`로 Juice Shop/DVWA를 기본, WebGoat/crAPI를 extended lab으로 관리한다.
- 패키지 Compose 포트는 모두 `127.0.0.1`에만 bind한다.
- deterministic release gate와 외부 취약 앱 benchmark를 분리해 로컬 속도뿐 아니라 confirmed recall과
  false positive를 함께 측정한다.

## 후속 통합 검증 결과

```text
전체 pytest: 602 passed in 51.75s
품질 게이트: PASS
positive recall: 1.0
positive confirmed recall: 1.0
positive/negative confirmed false positive: 0 / 0
positive/negative execution error: 0 / 0
wall-time p95: 2.660574s (limit 10s)
git diff --check: passed
```

Juice Shop + DVWA 외부 benchmark 재검증:

```text
artifact: artifacts/external-vulnerable-apps-20260720.json
available: 3, skipped: 0
cases: Juice Shop SQLi, DVWA SQLi, DVWA reflected XSS
request count: 280 (Juice Shop 24, DVWA SQLi 57, DVWA XSS 199)
total measured wall time: 8.712723s, p95: 3.090264s
detected/confirmed: 3 / 3
overall detected/confirmed recall: 1.0 / 1.0
false positive: 0
execution error: 0
```

새 제출 파이프라인 E2E:

- [confirmed-only index](artifacts/juice-shop-poc-20260720-v3/submission/index.md): 후보 4개 중 SQLi 1개만 confirmed 목록에 표시
- [bug-bounty report](artifacts/juice-shop-poc-20260720-v3/SAGE-FINDING-0003/05_bug_bounty_report.md)
- [structured proof + lineage](artifacts/juice-shop-poc-20260720-v3/SAGE-FINDING-0003/evidence/class_proof.json)
- [sanitized HAR](artifacts/juice-shop-poc-20260720-v3/SAGE-FINDING-0003/evidence/session.sanitized.har): baseline/true×2/false×2, response body 생략

실제 raw request import E2E도 같은 Juice Shop baseline request를 `sage run-request`에 입력해 SQLi를
`confirmed`(confidence 0.92)로 재현했다. 최종 산출물은
`artifacts/juice-shop-imported-request-v2/`에 있으며 method도 `GET`으로 보존된다.

## Interactive Chromium 로그인 추가

- `run`, `run-request`, `verify`에 `--interactive-login`을 추가했다.
- Chromium을 `headless=False`로 열어 사용자가 로그인/MFA/CAPTCHA/SSO를 직접 완료한다.
- Playwright storage state를 파일 없이 메모리로 캡처해 이후 browser probe에 복원한다.
- 대상 도메인 cookie만 built-in HTTP session과 named identity에 전달한다.
- `--login-token-key`가 지정된 경우에만 target local/sessionStorage 값을 Authorization header로 매핑한다.
- SSO/CDN host는 `--auth-scope`로 명시해야 하며 그 외 browser request는 차단한다.
- cross-origin redirect에서는 Authorization/Proxy-Authorization/explicit Cookie를 제거한다.
- authenticated run에서는 cache를 끄고 종료 시 모든 runtime credential/template/storage를 제거한다.
- 비밀번호 field, 로그인 DOM, screenshot, network body는 캡처하지 않는다.
- Windows/macOS/GUI Linux는 같은 코드 경로를 사용하며 Chrome/Edge channel도 선택할 수 있다.

집중 보안/회귀 테스트는 visible launch, target cookie filtering, storage token mapping, browser storage
rehydration, cross-origin credential stripping, runtime cleanup, CLI secret non-output을 검증한다.

실제 GUI smoke test에서는 `http://127.0.0.1:4280/login.php`에 Chromium 창을 `headless=False`로
열고, 자동 완료 후 cookie 2개를 memory-only storage state로 캡처한 다음 context/browser를 정상
종료했다. 이어 실제 `sage run --interactive-login` CLI도 같은 대상에서 session capture → HTTP/browser
runner 주입 → scan → sensitive runtime cleanup까지 정상 완료했다. 전체 pytest 602개와
positive/negative quality gate도 다시 통과했다.

## Multi-identity Chromium 로그인

- `--interactive-identity NAME[=LOGIN_URL]` 반복 옵션으로 attacker/victim 두 계정을 한 run에서 순차 캡처한다.
- 각 로그인은 새 visible Chromium browser/context에서 수행되어 cookie/localStorage/sessionStorage가 섞이지 않는다.
- 첫 번째 계정만 일반 authenticated HTTP session의 기본값으로 설치해 두 번째 계정이 덮어쓰지 않는다.
- 두 named browser storage state는 `params.identity`로 명시 선택할 수 있다.
- HTTP cookie 또는 명시한 storage token을 가진 두 계정은 AuthZ/IDOR runner의 identity 목록 앞에 배치되어
  attacker/victim/anonymous 동일 요청 비교에 사용된다.
- 중복 label과 2개 초과 요청은 브라우저 실행 전에 거부한다.
- 두 번째 캡처가 실패해도 먼저 받은 credential/storage를 즉시 정리한다.
- 로그에는 identity label, origin, item 개수만 기록하고 cookie/token/storage value는 출력하지 않는다.

실제 DVWA GUI smoke test에서 아래 흐름을 완료했다.

```text
attacker visible Chromium -> cookie 2개 memory-only capture -> browser/context close
victim visible Chromium   -> cookie 2개 memory-only capture -> browser/context close
first identity -> ordinary authenticated HTTP/browser default
attacker + victim -> AuthZ identity input
quick scan -> sensitive runtime cleanup
```

최종 검증:

```text
multi-identity 집중 테스트: 26 passed
전체 pytest: 608 passed in 48.89s
compileall: passed
git diff --check: passed
quality gate: PASS
full recall / confirmed recall: 1.0 / 1.0
positive / negative false positive: 0 / 0
positive / negative execution error: 0 / 0
full wall-time p95: 2.973089s (limit 10s)
```

## 현재 남은 제한

1. CWE/CVSS는 유형 기반 초안이므로 프로그램별 인증 조건과 실제 business impact는 제출자가 검토해야 한다.
2. 외부 collaborator마다 poll 응답 schema가 다르므로 현재 generic `interactions/events/data/results` adapter에
   맞지 않는 서비스는 전용 adapter가 필요하다.
3. OCR masking은 보조 장치이며 이미지 문맥의 모든 개인정보를 보장하지 않는다.
4. 실제 버그바운티에서는 프로그램 scope/rate limit/자동화 정책을 사용자가 명시적으로 반영해야 한다.

현재 상태에서 SAGE는 지원 취약점에 대해 “후보 발견”과 “제출 가능한 재현 증거”를 구분해 기록하며,
marker 반사만으로 취약점 confirmed를 만들지 않는다.
