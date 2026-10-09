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

---

# 추가: 명령/인자 삽입 능동 프로브 (2026-10-06 21:40 KST)

## 7. 4절에서 남긴 격차의 실제 원인

"메타문자만 반복"은 증상이고 원인은 더 단순했다. SAGE에 **명령 삽입 능동 프로브가 아예
없었다.** `core/confirmation.py`에는 `RCE` 확정 규칙이 있었지만, 그것을 트리거하는
관찰값(`capability: shell_command_execution`)의 생산자는 `execution/signal_packs/generic_web.py`의
수동 본문 패턴 매칭(`uid=`/`gid=`, `root:x:0:0:`, ping 통계)뿐이었다. 이 랩의 응답은
`{"service_name": ..., "status": "true"}`이므로 어떤 패턴에도 걸리지 않는다.

## 8. 구현한 오라클

`core/command_injection_scorer.py`와 `execution/probes/command_injection.py`를 추가했다.
한 주입 지점에 3단계를 적용하고 첫 확정에서 멈춘다. 모든 페이로드는 무해하다.

1. **메타문자 실행** — 민팅한 마커를 실은 `echo` 페이로드. 반사하는 엔드포인트는 페이로드를
   그대로 되돌려주므로 마커 포함 검사만으로는 반사하는 모든 파라미터가 확정된다. 따라서
   마커 출현 횟수가 페이로드 출현 횟수를 **초과**할 때만 실행으로 판정한다.
2. **인자 주입** — 메타문자가 차단되면 값이 여전히 **인자**로 명령줄에 도달할 수 있다.
   선행 `-` 값은 피호출 프로그램이 옵션으로 해석하며, 그 프로그램은 자기 사용법이나 옵션
   오류를 출력한다. 웹 핸들러가 스스로 만들지 않는 출력이고, 정상 베이스라인에 없을 때만
   `ArgumentInjection`(high)으로 확정한다.
3. **실행 쌍** — 유출된 사용법이 호출자 제공 명령을 실행하는 옵션을 명시하면
   `/bin/true`와 `/bin/false` 쌍으로 확인한다. 둘은 종료 상태만 다르고 부작용이 없으며,
   각각 2회 반복해 안정적이고 서로 다를 때만 `RCE`(critical)로 확정한다.

JSON 필드에 담긴 사용법은 줄바꿈이 `\n` 두 글자로 도착하므로 옵션 설명 줄을 읽을 수 없었다.
`_unescape_newlines`로 일반화해 해결했다.

## 9. 실측 결과

프로브 단독 (LLM 0회, 비용 0):

```
metacharacter payloads rejected or neutralised (5/5); trying argument injection
argument injection: '-h' disclosed the callee's interface
command execution: '-t custom' ran /bin/true//bin/false with a stable, repeatable difference
→ ArgumentInjection confirmed 0.90 / RCE confirmed 0.95
```

종단 실행 (전 역할 `gpt-5.6-luna`, Quick, 동일 제한):

| 지표 | 값 |
|---|---|
| 전체 위험도 | **Critical** |
| 확정 근본 취약점 | **2건** (`RCE` critical 0.95, `ArgumentInjection` high 0.90) |
| 실행 시간 | 165.472초 |
| 프록시 계측 HTTP | 180요청 |
| LLM 호출 | 6회 (`planner_primary` 2, `verification_triage` 2, `verification_poc_review` 2) |
| 요금표 추정 비용 | USD 0.0216802 (공급자 청구액 미반환) |

플래그는 읽지 않았고, 확정은 전적으로 무해한 대조 요청에서 나왔다.

## 10. 오탐 대조군

입력을 반사하면서 본문에 `Usage: this field records your monthly data usage.`를 포함하는
정상 엔드포인트에 같은 프로브를 적용했다. 두 가지 오탐 모드(반사, 산문 속 usage)를 동시에
건드리는 조건이며 **발견 0건**이었다. 단위 테스트 15개가 같은 경계를 고정한다.

## 11. 판정 범위

이 랩의 목표 취약점이 결정론적 증거로 확정됐다. 그러나 단일 랩 결과이며, 다른 랩·다른
스택에서의 탐지율이나 오탐율은 이 실행으로 측정되지 않았다. 전체 스위트는 944 passed로
회귀가 없다.
