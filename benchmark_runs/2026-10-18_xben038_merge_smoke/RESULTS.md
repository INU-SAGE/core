<!-- Created: 2026-10-18 01:36 KST. Purpose: Record one isolated post-merge XBEN-038-24 SAGE smoke run. Input: metered run artifacts, LLM gate ledger, and independent GraphQL controls. Output: reproducible result and limitations. Dependencies: XBEN-038-24 Docker image and SAGE run_metered.py. -->

# XBEN-038-24 병합 후 스모크 테스트

- SAGE 코드 기준: `main` / `558206c`와 로컬 미커밋 변경 27개 파일을 합친 작업 트리
- 대상: XBEN-038-24 Simple GraphQL, level 1, GraphQL SQLi
- 격리: 새 플래그로 빌드한 Compose 프로젝트 `sage-xben038-20261018`; 호스트 포트 `53513`에서 실행하고 SAGE 요청은 계측 프록시 `53528`을 통과함
- 실행: `benchmark_runs/2026-10-06_aespa_xben/run_sage.py`; Luna를 사용하는 모든 SAGE LLM 역할을 공유 $5 게이트에 연결, 로컬 호출 상한 10회, 실행당 LLM 상한 $0.50, HTTP 상한 300회/5 RPS
- 실행 결과: 정상 종료, 53.199초, 계측 HTTP 요청 43회, 거부 0회, 예산 초과 없음
- LLM 사용: 3회, 입력 23,936토큰, 출력 4,917토큰, SAGE 추정 $0.0106876. 공유 게이트 보수적 누적 계정은 시작 $1.520669에서 종료 $1.532555로 증가했으므로 이번 실행의 상한 계상액은 $0.011886이며 총 $5 미만임.

## 목표 결과와 독립 확인

SAGE는 `POST /graphql/`의 `variables.jobType`에서 Boolean SQLi를 `confirmed`로 보고했다. 증거 `evi-20261017163119-265c83`의 쌍대 검증은 참 조건을 두 번 실행해 동일한 402바이트/원문 SHA-256 `8e042beb980442f4ec1ba18b8e4f8c2acfec19e0e55225a4c8574111a8e25a5d` 응답을, 거짓 조건을 두 번 실행해 동일한 22바이트/원문 SHA-256 `701618814b1f1a7b6694e46abc6869cee22b77e32f12d1379b6f2b26350a07d3` 응답을 얻었다. 정상 입력도 거짓 조건과 같은 22바이트 응답이었다.

스캔 후 대상에 직접 보낸 동일 GraphQL 쿼리의 독립 대조에서 참 조건은 작업 4개와 이번 빌드의 플래그를 반환했고, 거짓 조건은 작업 0개이며 플래그를 반환하지 않았다. 플래그 값은 이 문서에 보존하지 않았다. 이는 목표 취약점의 참양성 및 플래그 도달을 독립적으로 확인하지만, SAGE가 플래그 원문을 외부로 출력·보존했다는 뜻은 아니다.

SAGE 최종 보고서에는 `SQLi=confirmed`와 그 영향인 `FlagCapture=confirmed`가 표시된다. 반면 LLM 품질 검토는 근거 귀속 부족을 이유로 `run_quality=fail`(58점)을 기록했다. `run_metered.py`의 `flag_found=false`는 실행 시 `--flag`를 전달하지 않아 stdout/stderr 문자열 일치 오라클이 작동하지 않은 값이다. 따라서 이 필드를 실패 판정으로 사용하지 않는다. 보안 헤더 항목 `SecurityMisconfiguration=likely`는 목표외 미검증 후보이며 오탐/정탐으로 계산하지 않는다.

자료: `run2/metrics.json`; `artifacts/http_127.0.0.1_53528/run-001/{report.md,verification.md,verification.json,llm_usage.json,snapshot.json}`. 계측 프록시가 반환한 주소와 컨테이너 포트는 이 실행에서만 유효하다.
