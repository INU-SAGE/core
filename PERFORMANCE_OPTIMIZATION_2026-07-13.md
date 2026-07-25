# SAGE 프로젝트 분석 및 성능 최적화 보고서

작성일: 2026-07-13

## 1. 프로젝트 성격

SAGE는 웹, 로컬 저장소, MCP 엔드포인트를 대상으로 동작하는 로컬 우선 보안 점검 오케스트레이터다.

주요 실행 흐름은 다음과 같다.

```text
target / instruction
  -> adaptive planner
  -> scheduler + safety/scope policy
  -> HTTP / browser / code / local / container / remote runner
  -> evidence store + knowledge graph
  -> candidate queue + deterministic confirmation
  -> semantic verification
  -> Markdown / HTML / JSON artifacts
```

단순 스캐너가 아니라 다음 작업을 한 실행 안에서 조합한다.

- 웹 요청, 폼, 브라우저 기반 동적 검증
- 저장소 인덱싱, 심볼 검색, 경량 SAST
- SQLi, SSTI, SSRF, XSS, misconfiguration, IDOR 등의 결정론적 검증 채널
- MCP transport와 tool/resource 노출 점검
- LLM 기반 planner, escalation, report, verification
- 증거, claim, candidate, verification 결과의 지속 저장

## 2. 확인한 주요 병목

1. 고정 batch 단위 실행 때문에 빠른 작업이 끝나도 느린 작업을 기다렸다.
2. 저장소 인덱싱과 source-hint 분석이 같은 트리를 반복 순회하고 파일을 다시 읽었다.
3. 심볼 line number 계산이 매 match마다 앞부분의 newline을 다시 세어 큰 파일에서 O(n^2)에 가까웠다.
4. 저장소 전체 dump와 외부 도구 출력, HTTP 응답에 실질적인 메모리 상한이 없었다.
5. 캐시 파일을 자주 쓰고, 동시 접근·손상 entry·실패 결과 처리 계약이 약했다.
6. 매 step마다 전체 snapshot/runlog와 `latest` 사본을 다시 만들었다.
7. planner, report, verifier가 서로 독립적으로 LLM을 호출해 전역 호출 상한이 없었다.
8. LLM provider 탐색과 HTTP connection 생성이 반복됐다.
9. 최종 candidate/report/verification이 증거 변화 없이 중복 생성됐다.
10. TUI와 CLI가 orchestrator의 verification 결과를 다시 검증했다.
11. DOM XSS browser probe가 XSS 신호가 없는 대상에도 실행됐다.
12. eval이 cache, 반복 횟수, LLM 상태를 분리하지 않아 성능 수치의 재현성이 낮았다.
13. wheel에 registry/eval/handoff 데이터가 실제로 포함되는지 검증하지 않았다.

## 3. 적용한 개선

### 3.1 실행 큐와 deadline

- `PlanExecutor`를 고정 wave 방식에서 work-conserving queue로 변경했다.
- 하나의 future가 끝나면 다른 느린 future를 기다리지 않고 빈 worker slot을 즉시 채운다.
- queue wait, runner, planner 시간을 step별로 기록한다.
- fallback runner들이 각각 전체 timeout을 쓰지 않고 하나의 step deadline을 공유한다.
- deadline이 끝난 경우 `exit_code=124`와 실제 마지막 runner 정보를 보존한다.
- 실행 중 한 번 `127`이 나온 tool/runner 조합은 같은 runtime에서 반복 시도를 생략한다.

### 3.2 실행 결과 캐시

- 캐시를 runtime 메모리에 한 번 적재하고 RLock으로 보호한다.
- JSON은 임시 파일 작성 후 atomic replace한다.
- 기본 최대 2,000 entry와 TTL pruning을 적용했다.
- 성공한 `exit_code=0` 결과만 캐시한다.
- timeout과 transient failure는 캐시하지 않는다.
- 손상된 timestamp entry는 해당 entry만 제거한다.
- cache hit는 원 실행의 HTTP 요청 수와 응답 byte를 다시 집계하지 않는다.
- checkpoint/finalize 시 dirty cache를 flush한다.

### 3.3 체크포인트와 artifact

- 일반 실행 checkpoint 기본값을 `10 steps 또는 5초`로 변경했다.
- MCP audit은 `3 steps 또는 5초`를 기본값으로 사용한다.
- 종료 시에는 항상 final checkpoint를 쓴다.
- `latest` artifact는 가능한 경우 hard link를 사용하고, 지원되지 않는 파일시스템에서만 copy로 fallback한다.
- `latest/pointer.txt`로 실제 run directory를 찾으므로 resume이 복제 디렉터리에 의존하지 않는다.
- HTML report 생성 시 이미 만든 Markdown을 재사용한다.

### 3.4 저장소 인덱싱과 검색

- `rglob` 후 사후 필터링 대신 `os.walk(topdown=True)`에서 `.git`, virtualenv, cache, build, artifacts, `node_modules` 등을 선제 pruning한다.
- source/config allowlist, symlink 제외, 512KB 파일 상한, binary 판별을 적용했다.
- 첫 순회에서 읽은 text를 source-hint 분석에 재사용한다.
- directory/file fingerprint로 index 유효성을 확인한다.
- 동일 repository의 동시 index 요청은 per-root single-flight lock으로 하나만 실행한다.
- line number 계산은 newline offset + `bisect`로 변경했다.
- snippet은 fingerprint 기반 LRU를 사용한다.
- symbol risk score는 실제 match에만 계산하고 캐시한다.

### 3.5 저장소 dump와 프로세스 출력

- recursive repository dump는 source/config 파일만 결정적으로 출력한다.
- 기본 상한은 전체 256KB, 파일당 128KB다.
- symlink, binary, 생성물 디렉터리, 과대 파일을 제외한다.
- 로컬 도구 stdout/stderr는 RAM의 PIPE에 무제한 축적하지 않고 임시 파일로 받는다.
- `SAGE_MAX_TOOL_OUTPUT_BYTES` 기본 2,000,000 byte까지만 parser/evidence에 전달한다.

### 3.6 HTTP와 MCP

- 일반 HTTP와 MCP JSON-RPC 응답은 `max + 1` byte만 stream으로 읽어 truncation을 판별한다.
- 기본 상한은 `SAGE_MAX_HTTP_RESPONSE_BYTES=2000000`이다.
- MCP SSE는 `iter_lines`를 유지하면서 저장 body 크기를 제한한다.
- SSE worker의 context를 전달해 동시 실행별 요청 메트릭을 정확히 귀속한다.
- timeout으로 응답이 없어도 요청 자체는 집계한다.
- POST가 이미 JSON-RPC 응답을 반환한 경우 SSE의 고정 5초 대기를 생략한다.
- request count와 captured response bytes를 run/step metrics에 기록한다.

### 3.7 LLM 호출 경로

- `requests.Session`을 client마다 재사용한다.
- 명시된 instance의 base URL/model을 provider auto 탐색의 첫 후보로 사용한다.
- 성공한 provider resolution을 재사용하고 실패도 기본 30초 negative cache한다.
- compact UTF-8 JSON request body와 provider별 output token 상한을 적용한다.
- planner client와 TUI chat client를 실행 범위에서 재사용한다.
- `LLMCallBudget`을 planner, escalation, report, verification이 공유한다.
- planner/escalation은 final verification용 reserve를 침범할 수 없다.
- MCP audit도 같은 budget을 report와 CLI/TUI verification까지 전달한다.
- provider 설정이 전혀 없는 MCP report는 client를 생성하거나 localhost를 probe하지 않는다.

### 3.8 중복 분석과 검증 제거

- evidence/claim/KG revision이 같으면 마지막 candidate/report/verification을 재사용한다.
- context-only repository prepass는 verification을 실행하지 않는다.
- CLI `verify`와 TUI는 orchestrator가 반환한 verification을 우선 재사용한다.
- TUI의 context repository run도 verification을 생략한다.

### 3.9 DOM XSS probe 선별

- 명시적 XSS/browser 요청, form, DOM sink, 또는 보호되지 않은 HTML reflection이 있을 때만 browser probe를 계획한다.
- strong CSP를 HTTP observation으로 기록하고 reflection-only probe를 억제한다.
- probe signature를 payload 값이 아닌 `route + parameter`로 정규화한다.
- query candidate가 있으면 불필요한 root form-mode probe를 만들지 않는다.

### 3.10 메트릭, eval, packaging

- 각 run에 `metrics.json`을 생성한다.
- total time, step/failure/cache, HTTP, artifact bytes, LLM usage, runner/planner/queue p50/p95를 기록한다.
- eval에 `--repeat`, `--cache-mode cold|warm|off`, `--cache-dir`, `--with-llm`을 추가했다.
- eval의 passive/full cache를 분리한다.
- 기본 eval은 `SAGE_MAX_LLM_CALLS=0`으로 LLM 상태를 격리하며, `--with-llm`일 때만 LLM latency를 포함한다.
- wheel에 registry YAML, evalkit, handoff template/example이 포함되도록 package data를 수정했다.
- `release_check.sh`가 wheel build, 새 venv 설치, isolated import, package data를 실제 검증한다.
- Docker browser extra에 Playwright/Chromium 설치를 포함했다.

## 4. 측정 결과

### 4.1 저장소 처리 micro benchmark

| 항목 | 변경 전 | 변경 후 | 개선 |
|---|---:|---:|---:|
| 심볼 line number 계산 | 0.179929s | 0.003561s | 약 50.5배 |
| 실제 저장소 index cold/warm | 0.197308s | 0.000600s | warm 약 328.6배 |
| recursive dump 후보/출력 | 170.49MiB | 기본 256KB | 약 698배 축소 |
| 동일 저장소 동시 index 8건 | 중복 가능 | index object 1개 | single-flight |

### 4.2 DOM browser probe

| 항목 | 변경 전 | 변경 후 |
|---|---:|---:|
| 전체 `dom_xss_probe` | 33 | 2 |
| 비-XSS target의 probe | 24 | 0 |
| 감소율 | - | 93.9% |
| full recall | 1.0 | 1.0 |
| false positive | 0 | 0 |

동일 작업 트리가 계속 개선되는 동안 측정한 cold suite 전체 실시간은 `38.99초 -> 25.74초`로 약 34.0% 감소했다. 이 차이는 DOM gating 하나가 아니라 queue, checkpoint, indexing 등 동시 변경의 합산 결과다.

### 4.3 최종 deterministic cold eval

명령:

```bash
.venv/bin/python -m sage.evalkit.run_eval --suite --cache-mode cold
```

| 지표 | Passive | Full |
|---|---:|---:|
| recall | 0.375 | 1.0 (8/8) |
| confirmed recall | 0.25 | 1.0 |
| false positives | 0 | 0 |
| errors | 0 | 0 |
| wall p50 | 2.018750s | 2.020117s |
| wall p95 | 2.048135s | 2.026919s |
| tool runs | 48 | 90 |
| HTTP request steps | 33 | 33 |
| cold cache hits | 0 | 0 |

Full mode는 추가 deterministic probe를 실행하면서도 per-target p95가 passive보다 높아지지 않았고, 6개 lab의 8개 expected class를 모두 confirmed 상태로 회수했다.

### 4.4 회귀와 배포 검증

최종 확인 명령:

```bash
./scripts/release_check.sh
```

확인 범위:

- 전체 pytest suite
- Python import layout
- CLI entrypoint
- wheel build
- 새 virtualenv에 wheel 설치
- isolated import
- registry/evalkit/handoff package data
- Playwright optional dependency metadata

최종 테스트 수는 문서 작성 직전 기준 465개이며, wheel smoke 결과는 `wheel-smoke-ok`다.

## 5. 운영 설정

| 환경변수 | 기본값 | 용도 |
|---|---:|---|
| `SAGE_MAX_LLM_CALLS` | 6 | run 전체 LLM 호출 상한 |
| `SAGE_VERIFY_RESERVED_LLM_CALLS` | 2 | final verification 예약 호출 수 |
| `SAGE_LLM_MAX_OUTPUT_TOKENS` | 4096 | 기본 LLM 출력 token 상한 |
| `SAGE_LLM_RESOLVE_FAILURE_TTL_SEC` | 30 | provider 탐색 실패 negative cache |
| `SAGE_CACHE_ENABLED` | true | execution result cache on/off |
| `SAGE_CACHE_PATH` | `.sage_cache/results.json` | cache 파일 위치 |
| `SAGE_CHECKPOINT_EVERY_STEPS` | 일반 10, MCP 3 | checkpoint step 주기 |
| `SAGE_CHECKPOINT_EVERY_SEC` | 5 | checkpoint 시간 주기 |
| `SAGE_MAX_HTTP_RESPONSE_BYTES` | 2,000,000 | HTTP/MCP 저장 body 상한 |
| `SAGE_MAX_TOOL_OUTPUT_BYTES` | 2,000,000 | local tool stdout/stderr 상한 |

반복 benchmark 예시:

```bash
# 재현 가능한 cold deterministic 평가
.venv/bin/python -m sage.evalkit.run_eval --suite --repeat 3 --cache-mode cold

# cache 효과 측정
.venv/bin/python -m sage.evalkit.run_eval --suite --repeat 3 --cache-mode warm

# 실제 configured LLM latency 포함
.venv/bin/python -m sage.evalkit.run_eval --suite --repeat 3 --cache-mode cold --with-llm
```

## 6. 남은 제약과 주의점

- HTTP/tool/source 상한은 메모리를 보호하지만, 상한 뒤에만 존재하는 신호는 놓칠 수 있다. 대상 특성에 맞춰 환경변수 또는 runner 설정을 높여야 한다.
- indexer는 기본적으로 512KB 이하의 allowlisted source/config 파일을 분석한다. 대형 generated source나 비표준 확장자는 제외될 수 있다.
- hard link를 지원하지 않는 파일시스템에서는 기존 text copy fallback을 사용하므로 artifact I/O 절감 폭이 작다.
- deterministic eval은 의도적으로 LLM 비용을 제외한다. provider별 latency와 비용은 `--with-llm`으로 별도 측정해야 한다.
- Chromium을 포함하는 전체 Docker image build는 실행하지 않았다. 로컬 Playwright browser test와 wheel metadata는 검증했다.
- 현재 worktree에는 이번 성능 작업 전부터 존재한 미커밋 변경이 포함돼 있다. 기존 변경을 되돌리거나 정리하지 않았다.

## 7. 핵심 결론

가장 큰 효과는 더 빠른 개별 함수 하나가 아니라 불필요한 일을 실행하지 않도록 만든 데서 나왔다.

- 실행기는 worker slot을 쉬게 하지 않는다.
- repository는 한 번 순회하고 같은 index를 재사용한다.
- browser는 XSS 근거가 있는 route만 연다.
- LLM은 하나의 run budget 안에서 재사용하고 verification 몫을 보존한다.
- output, response, dump, cache, artifact에는 명시적인 상한과 수명 주기가 있다.
- 성능 수치는 cold/warm, passive/full, LLM on/off 조건을 분리해 재현할 수 있다.
