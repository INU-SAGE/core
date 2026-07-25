# SAGE 구조 리뷰

## 1. 프로젝트 한줄 요약

SAGE는 허가된 버그바운티/워게임 웹 타깃, 로컬 저장소, MCP 서버를 대상으로 하는
scope-controlled 보안 탐색 오케스트레이터다. evidence와 민감한 분석 상태는 local-first로
보관하지만, 실행 목표를 로컬 성능에 한정하지 않는다.

단순히 여러 보안 도구를 순서대로 실행하는 스캐너가 아니라, 실행 결과를 evidence로 저장하고, 그 evidence를 지식 그래프와 후보 취약점 큐로 바꾼 뒤, 필요하면 LLM 검증과 PoC handoff까지 이어가는 구조를 가진다.

핵심 방향은 다음과 같다.

- deterministic tool execution: 실제 도구 실행과 HTTP 요청으로 관찰값 수집
- evidence ledger: 모든 실행 결과를 증거 단위로 저장
- adaptive planning: 관찰 결과에 따라 다음 실행 단계를 동적으로 추가
- candidate-driven CRS: 수집된 신호를 취약점 후보 큐로 정리
- staged verification: heuristic 또는 LLM role 기반으로 결과 검증
- handoff artifacts: Codex -> Claude -> Codex 같은 모델 간 검증 흐름을 Markdown artifact로 남김

## 2. 전체 디렉터리 스켈레톤

```text
sage/
├── app/
│   ├── cli.py                 # CLI 엔트리포인트: run, verify, mcp-audit, handoff, tui
│   ├── tui.py                 # 터미널 UI
│   └── installer.py           # 외부 도구 설치/체크
├── core/
│   ├── orchestrator.py        # 전체 실행 루프의 중심
│   ├── planner.py             # 휴리스틱 + LLM 기반 계획 생성/수정
│   ├── verifier.py            # 실행 결과 검증
│   ├── candidates.py          # evidence -> 취약점 후보 큐 변환
│   ├── policy.py              # 위험 도구 실행 정책
│   ├── scope_guard.py         # 타깃 scope 검증
│   ├── scheduler.py           # 실행 순서/도구 health 관리
│   └── budget.py              # 후보 수, LLM 호출 예산 제어
├── execution/
│   ├── runner.py              # 실행 runtime: builtin/local/container/remote 선택
│   ├── http_runner.py         # HTTP 요청 및 HTML/JSON 관찰값 추출
│   ├── browser_runner.py      # 브라우저 렌더링 기반 관찰
│   ├── code_runner.py         # repo_index, symbol_search 실행
│   ├── local_runner.py        # 로컬 shell 기반 도구 실행
│   ├── container_runner.py    # Docker 기반 실행
│   └── remote_runner.py       # 원격 실행 확장 포인트
├── parsers/
│   ├── recon/                 # httpx, katana, subfinder 등 결과 parser
│   ├── web/                   # dalfox, sqlmap, ffuf 등 결과 parser
│   ├── api/                   # MCP, GraphQL 관련 parser
│   └── infra/                 # TLS 등 infra parser
├── registry/
│   ├── tools.yaml             # 도구 정의, runner, parser, policy 선언
│   └── scenarios.yaml         # default/recon_only/repo_audit/mcp 실행 시나리오
├── memory/
│   ├── evidence_store.py      # 실행 결과와 claim 저장
│   ├── kg.py                  # 관찰값 기반 knowledge graph
│   └── vector_store.py        # 향후 검색/메모리 확장 포인트
├── reporting/
│   ├── report_md.py           # Markdown report 생성
│   ├── report_html.py         # HTML report 생성
│   └── report_mcp.py          # MCP audit report
├── handoff/
│   ├── models.py              # handoff packet 데이터 모델
│   ├── store.py               # handoff artifact 저장
│   ├── validator.py           # PoC/handoff gate 검증
│   └── templates/             # candidate, validation, PoC plan/result 템플릿
├── targets/
│   └── detector.py            # URL/file/repo 타깃 종류 판별
├── tests/
│   └── ...                    # pytest 기반 단위/통합 테스트
├── README.md
├── pyproject.toml
└── Makefile
```

## 3. 실행 진입점

SAGE는 `pyproject.toml`에서 다음 CLI를 등록한다.

```toml
[project.scripts]
sage = "sage.app.cli:main"
```

사용자는 보통 아래 명령으로 실행한다.

```bash
sage run http://localhost:5001/
sage verify http://localhost:5001/
sage mcp-audit http://127.0.0.1:3304/mcp
sage run http://localhost:5001/ --context ./app.py --instruction "find flag"
sage run http://localhost:5001/ --poc
sage run http://localhost:5001/ --wargame
```

CLI는 `app/cli.py`에서 인자를 해석한 뒤 `SAGECoreOrchestrator` 또는 `MCPAuditRunner`를 생성해서 실제 workflow를 실행한다.

## 4. 전체 동작 흐름

### 4.1 기본 run 흐름

```text
사용자 CLI 입력
  ↓
app/cli.py
  ↓
SAGECoreOrchestrator.run()
  ↓
scope guard로 타깃 허용 여부 확인
  ↓
planner.bootstrap_plan()으로 초기 실행 계획 생성
  ↓
scheduler.schedule()로 실행 순서 정리
  ↓
ExecutionRuntime.execute()로 각 step 실행
  ↓
runner/parser가 observations 추출
  ↓
KnowledgeGraph와 EvidenceStore에 저장
  ↓
planner.self_correct()로 후속 step 생성
  ↓
반복 실행
  ↓
report.md, report.html, candidates.json, runlog.json, snapshot.json 생성
  ↓
VerificationJudge로 최종 검증
  ↓
필요 시 handoff artifact와 PoC evidence 생성
```

### 4.2 계획 수립 방식

초기 계획은 `registry/scenarios.yaml`의 scenario를 기반으로 만들어진다.

예를 들어 `default` scenario는 다음 계열의 도구를 실행하도록 구성되어 있다.

```text
naabu -> httpx -> whatweb -> katana -> ffuf -> dalfox -> tplmap -> testssl
```

반면 로컬 저장소 분석용 `repo_audit`는 다음과 같이 코드 중심이다.

```text
repo_index
symbol_search auth
symbol_search token
symbol_search password
symbol_search secret
symbol_search exec
symbol_search sql
```

이후 실행 결과에서 endpoint, form, reflection, vuln, exposure, risky_symbol 같은 observation이 나오면 planner가 후속 step을 만든다. 예를 들어 HTTP 응답에서 form이 발견되면 form submit step을 만들 수 있고, JS의 `fetch('/api/docs')`가 발견되면 해당 API endpoint를 추가로 요청할 수 있다.

### 4.3 실행 runtime

`ExecutionRuntime`은 `registry/tools.yaml`의 runner 설정을 보고 어떤 방식으로 실행할지 결정한다.

지원하는 실행 방식은 다음과 같다.

- `builtin`: Python 내부 구현으로 실행, 예: `http_request`, `mcp_probe`
- `builtin_browser`: 브라우저 렌더링 기반 실행
- `builtin_code`: repo index, symbol search 같은 코드 분석 실행
- `local`: 로컬 shell command 실행
- `container`: Docker container 기반 실행
- `remote`: 원격 실행 확장 포인트

GET HTTP 요청처럼 비교적 안정적인 실행 결과는 `.sage_cache/results.json`에 캐시된다. POST 요청, form submit, login/admin/flag 관련 URL은 캐시하지 않도록 되어 있다.

### 4.4 Evidence와 Knowledge Graph

실행 결과는 바로 버리지 않고 `EvidenceStore`에 기록된다.

각 evidence record는 대략 다음 정보를 가진다.

```json
{
  "evidence_id": "evi-...",
  "timestamp": "...",
  "step": {"tool": "...", "target": "...", "params": {}},
  "runner": "builtin",
  "exit_code": 0,
  "attempts": [],
  "observations": [],
  "stdout": "...",
  "stderr": "..."
}
```

그리고 observation마다 claim도 만들어진다.

```text
claim: observation_claim
statement: endpoint=http://example.com/api/docs
confidence: 0.75
evidence_links: [evi-...]
```

즉 SAGE의 보고서는 단순 요약이 아니라 “어떤 도구가 어떤 증거를 만들었고, 그 증거가 어떤 claim을 뒷받침하는지”를 추적할 수 있는 구조다.

### 4.5 Candidate-driven CRS 흐름

SAGE의 중요한 특징 중 하나는 evidence를 바로 최종 취약점이라고 보지 않고, 먼저 후보 큐로 정리한다는 점이다.

`core/candidates.py`의 `CandidateQueue.from_evidence()`는 evidence 안의 observation을 보고 다음 타입의 신호를 후보화한다.

- `vuln`
- `reflection`
- `exposure`
- `api_finding`
- `risky_symbol`
- `code_snippet`
- `symbol_match`

그 결과 `candidates.json`이 만들어진다.

```json
{
  "mode": "candidate_driven_crs",
  "budget": {
    "max_candidates": 5,
    "llm_budget_usd": 0.5
  },
  "count": 2,
  "candidates": [
    {
      "candidate_id": "cand-0001-...",
      "vuln_class": "InfoLeak",
      "surface": "/api/docs",
      "summary": "InfoLeak candidate from http_request: privileged_document_id:255",
      "score": 0.9,
      "evidence_ids": ["evi-..."],
      "missing": []
    }
  ]
}
```

이 구조는 “발견된 모든 것”을 무작정 LLM에 넘기지 않고, 점수화된 후보만 추려서 검증 비용을 줄이는 데 의미가 있다.

### 4.6 검증 흐름

`VerificationJudge`는 기본적으로 heuristic 점수를 만든다.

주요 기준은 다음과 같다.

- 실행 성공률
- evidence id 존재 여부
- report 구조 완성도
- 최소한의 autonomous 실행 여부

LLM 환경변수가 설정되어 있으면 role별 검증 pipeline을 탄다.

```text
SAGE_REVIEW_PRIMARY_LLM_*    # 1차 리뷰
SAGE_REVIEW_SECONDARY_LLM_*  # 선택적 2차 리뷰
SAGE_POC_LLM_*               # 최종 PoC 중심 판단
```

검증 결과가 fail이고 next action이 있으면, orchestrator는 verification feedback을 다시 planner에 넣어 후속 step을 생성할 수 있다.

즉 SAGE는 한 번 실행하고 끝나는 구조가 아니라, “검증자가 부족하다고 판단한 증거를 다시 수집하러 가는” loop를 가진다.

### 4.7 Handoff와 PoC artifact

`--handoff`, `--poc`, `--wargame` 옵션을 사용하면 handoff artifact가 만들어진다.

생성 위치는 기본적으로 다음과 같다.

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
    ├── browser_console.txt       # XSS 실행 성공 시
    ├── browser_dom.html          # XSS 실행 성공 시
    ├── session.sanitized.har     # 응답 body 없이 request/status/hash 보존
    ├── browser_execution.png     # XSS 실행 성공 시
    ├── browser_execution.redacted.png  # OCR 마스킹이 수행된 경우
    └── screenshot_redaction.json

artifacts/handoff/submission/
├── index.md                      # confirmed + 중복 제거된 제출 목록
├── index.json                    # 전체 triage 상태
└── confirmed/                    # 확정 finding 바로가기
```

이 흐름은 “Codex가 후보를 만들고, Claude가 검증하고, Codex가 PoC 계획/결과를 정리한다”는 모델 간 역할 분리를 염두에 둔 구조다.

PoC는 바로 위험한 exploit을 실행하는 것이 아니라, 취약점 종류별 비파괴 증명 방식으로 제한되어 있다.

| 취약점 | 증명 방식 | 요청 상한/데이터 제한 |
|---|---|---|
| SQLi | response-informed baseline/true/false boolean oracle | 최대 8개 안전 문맥 후보, 첫 안정 증명에서 중단, 레코드 추출 없음 |
| XSS | 실제 브라우저에서 unique window marker 실행 | reflected/DOM 및 submit-then-view stored action, 쿠키 탈취 없음 |
| SSRF | authorized collaborator의 unique token callback | 단일 SSRF family, 내부 데이터 접근 없음 |
| IDOR/AuthZ | 사용자 A/B와 anonymous 응답 비교 | 최대 두 test identity, credential 저장 없음 |
| SSTI | 임의 산술식의 계산 결과 확인 | 최대 두 payload, 명령 실행 없음 |
| NoSQLi | literal/$eq/$ne 3-way oracle | 3회, 데이터 덤프 없음 |
| 기타 | harmless marker baseline/test diff | 2회 |

`05_bug_bounty_report.md`는 제출용 설명과 재현 절차를, `poc_bundle.json`은 같은 내용을
기계 판독 가능한 형태로, `reproduce.sh`는 credential placeholder를 사용한 curl 명령으로 남긴다.
보고서에는 취약점 유형별 CWE와 CVSS v3.1 vector 초안도 포함되지만, 실제 프로그램의 인증 조건,
scope change, 업무 영향을 반영해 제출자가 다시 계산해야 한다.
텍스트 산출물은 Authorization/Cookie/token/password/flag/query secret을 마스킹한다. sanitized HAR는
응답 body를 생략하고 raw/canonical fingerprint만 보존한다. 브라우저 스크린샷은 Pillow/pytesseract와
Tesseract가 있으면 이메일, flag, JWT, token/password 표현, 카드번호 후보를 OCR 마스킹한다. OCR을 사용할
수 없거나 화면 문맥상 민감정보가 남을 수 있으므로 제출 전 사람 검토는 여전히 필요하다.

### 4.8 캡처 요청 재현과 실전 랩

`sage run-request`는 Burp/브라우저에서 가져온 raw HTTP, curl, HAR를 읽는다. 전체 인증값과 body는
메모리에만 두고 planner/evidence에는 opaque template ID와 injection point만 전달한다. query/form/JSON,
GraphQL variable, 숫자 path segment, 제한된 `X-*` header를 변이하며 HTML CSRF token을 실행 직전에
새로 받을 수 있다.

`evalkit/labctl.py`와 `evalkit/docker-compose.benchmark.yml`은 Juice Shop, DVWA, WebGoat, crAPI를
loopback-only로 관리한다. deterministic positive/negative suite는 release gate로 유지하고, 이 외부 앱
matrix는 실제 앱 변화와 세션/CSRF/WAF 조건에서 confirmed recall을 따로 측정하는 용도다.

### 4.9 Interactive Chromium 로그인

`--interactive-login`을 사용하면 scan 전에 Playwright Chromium을 `headless=False`로 열고 사용자가
직접 로그인, MFA, CAPTCHA, SSO를 완료할 수 있다. 로그인 단계에서는 password field, DOM, screenshot,
network body를 수집하지 않는다. 완료 후 Playwright `storage_state()`를 파일 경로 없이 메모리에서 받고,
같은 run의 browser context에 localStorage/cookie를 복원한다. 대상 도메인 cookie와 사용자가 명시한
storage token만 built-in HTTP runner에 전달한다.

인증 세션이 활성화된 run은 response cache를 끈다. 서로 다른 origin으로 redirect될 때 explicit
Authorization/Cookie를 제거하고, 명령 종료 시 cookie jar, token header, identity, imported request
template, browser storage state를 모두 비운다. 외부 scanner command line에는 인증정보를 전달하지 않는다.

```text
visible Chromium login
  -> memory-only storage state
  -> browser probe context
  -> target-only HTTP cookie/header
  -> run
  -> sensitive runtime cleanup
```

Windows/macOS/GUI Linux에서 같은 구조를 사용한다. Docker/CI/headless 환경은 기존 raw request 또는
수동 token import 경로를 사용한다.

`--interactive-identity NAME[=LOGIN_URL]`을 최대 두 번 반복하면 attacker/victim 로그인을 순차적으로
각각 새로운 visible Chromium browser/context에서 받는다. 첫 번째 identity만 일반 HTTP/browser scan의
기본 session이 되고, 두 storage state와 sessionStorage는 이름별로 분리된다. HTTP로 변환 가능한 target
cookie 또는 `--login-token-key` token이 있는 identity는 기존 AuthZ/IDOR probe에 우선순위대로 전달되어
동일 request를 attacker, victim, anonymous로 재생한다. planner/evidence에는 identity label과 response
status/length/hash만 남으며 credential 값은 남지 않는다. browser step의 `params.identity`로 특정 named
storage state를 선택할 수 있고, 존재하지 않는 identity 이름은 기본 계정으로 fallback하지 않고 실패한다.

```bash
sage run https://app.example.com/api/orders/42 \
  --interactive-identity attacker=https://app.example.com/login \
  --interactive-identity victim=https://app.example.com/login \
  --login-token-key access_token \
  --scope app.example.com
```

## 5. 차별적인 부분

### 5.1 단순 scanner가 아니라 evidence-oriented orchestrator

일반적인 보안 자동화 도구는 여러 scanner를 실행하고 결과를 모아서 report를 만든다.

SAGE는 결과를 곧바로 report로 보내지 않고 다음 단계를 거친다.

```text
raw output
  -> parser/builtin observation
  -> evidence record
  -> claim
  -> knowledge graph
  -> candidate queue
  -> verification
  -> report/handoff
```

이 구조 덕분에 “왜 이 취약점 후보가 나왔는지”, “어떤 실행 결과가 근거인지”, “무엇이 아직 부족한지”를 추적할 수 있다.

### 5.2 Candidate-driven CRS 구조

SAGE는 모든 관찰값을 동일하게 다루지 않고 후보 취약점으로 점수화한다.

특히 `--max-candidates`, `--llm-budget-usd`, `SAGE_MAX_LLM_CALLS` 같은 budget 개념이 들어가 있다. 이 점은 대형 agent swarm 대신 제한된 후보만 집중 분석하는 CRS 스타일과 맞닿아 있다.

차별점은 다음이다.

- 관찰값을 후보 취약점 단위로 정규화
- 후보별 score, surface, parameter, evidence id 저장
- LLM 검증 전에 후보 수를 줄일 수 있음
- patch generation은 기본 비활성화하여 탐색/검증에 집중

### 5.3 Context-first web exploitation 흐름

`--context ./app.py` 또는 repo path를 주면 SAGE는 웹 타깃을 바로 때리기 전에 로컬 소스코드를 먼저 읽는다.

흐름은 다음과 같다.

```text
local file/repo 분석
  ↓
source-derived hypothesis 생성
  ↓
web target에 대해 해당 가설 우선 검증
```

이 방식은 CTF, Dreamhack, 졸작 demo 환경에서 특히 유리하다. 블라인드 크롤링보다 소스코드에서 먼저 token, secret, auth, exec, sql, file path 같은 단서를 찾고, 그 단서를 웹 요청으로 검증하기 때문이다.

### 5.4 HTTP runner에 보안 의미를 가진 관찰 추출이 들어감

`execution/http_runner.py`는 단순히 HTTP response를 받아오는 역할만 하지 않는다.

HTML/JSON을 파싱하면서 다음 신호를 추출한다.

- 링크, script src, form action
- form field와 parameter
- JS redirect
- JS `fetch`, `axios`, `$.ajax`, `$.get`, `$.post` URL
- reflection
- GraphQL/API hint
- CSRF token
- 401/403 auth signal
- 500 error 기반 vuln signal
- SQL error
- debug traceback
- command output marker
- file read marker
- flag-like secret
- privileged document id

특히 JSON 응답에서 `classification=confidential`, `role=admin`, title에 `secret`, `flag`, `restricted` 같은 값이 있으면 `exposure` 후보를 만든다. 이 부분은 일반 크롤러보다 CTF/CRS형 목표에 맞춘 보안 의미 추출이라고 볼 수 있다.

### 5.5 안전 정책과 scope guard가 실행 루프 안에 있음

SAGE는 실행 전에 scope를 확인하고, 각 step마다 destructive/high_risk 정책을 확인한다.

profile은 다음처럼 동작한다.

- `safe`: destructive와 high_risk 차단
- `normal`: destructive 차단
- `exploit`: 더 공격적인 실행 허용
- `--force`: 정책 우회 허용

이 구조는 보안 자동화 도구에서 중요한 부분이다. LLM이 제안한 명령이라도 바로 실행하지 않고, tool manifest의 policy와 profile을 기준으로 gate를 통과해야 한다.

### 5.6 Runlog, snapshot, latest artifact 구조

각 실행은 다음 위치에 저장된다.

```text
artifacts/<target>/run-001/
artifacts/<target>/latest/
```

대표 파일은 다음과 같다.

```text
report.md
report.html
candidates.json
runlog.json
runlog.summary.md
snapshot.json
verification.json
verification.md
```

`snapshot.json`에는 remaining plan, evidence, claims, planner retry count, scheduler health가 저장된다. 따라서 실행 중단 후 resume할 수 있는 구조를 갖는다.

### 5.7 MCP audit를 별도 first-class workflow로 다룸

SAGE는 일반 웹 스캔뿐 아니라 MCP 서버 audit를 별도 흐름으로 둔다.

MCP audit에서는 다음을 본다.

- `initialize`
- `tools/list`
- `resources/list`
- `prompts/list`
- `tools/call`
- SSE transport
- direct HTTP JSON-RPC transport
- tool exposure
- prompt injection / instruction-bearing output

MCP는 일반 웹 취약점과 다른 신뢰 경계가 있으므로, 별도 parser와 report/verification focus를 둔 점이 차별적이다.

### 5.8 모델 간 handoff를 artifact로 남김

SAGE의 handoff 구조는 단순히 LLM을 한 번 호출하는 것이 아니라, 모델 간 판단 과정을 파일로 남긴다.

```text
01_candidate.md   # 후보 취약점
02_validation.md  # 검증 판단
03_poc_plan.md    # 안전한 PoC 계획
04_poc_result.md  # 실행 결과
```

이 방식은 발표/감사/재현 관점에서 장점이 있다. 나중에 “왜 이 PoC를 실행했는지”, “어떤 안전 제약이 있었는지”, “검증자가 무엇을 승인했는지”를 추적할 수 있다.

## 6. 일반 스캐너와 비교

| 구분 | 일반 스캐너 | SAGE |
|---|---|---|
| 실행 방식 | 정해진 도구 순차 실행 | 관찰 기반 adaptive planning |
| 결과 저장 | scanner output/report 중심 | evidence, claim, KG, candidate 중심 |
| LLM 사용 | 결과 요약 또는 질의응답 | 계획, 검증, handoff, follow-up에 사용 |
| PoC | 수동 또는 별도 스크립트 | marker 기반 gated PoC artifact |
| 코드 분석 | 별도 SAST 도구 의존 | repo_index, symbol_search와 웹 검증 연결 |
| MCP 지원 | 거의 없음 | MCP audit workflow 내장 |
| 예산 제어 | 보통 없음 | candidate 수와 LLM call budget 개념 존재 |

## 7. 현재 구조상 강점

- CLI, core, execution, parser, reporting, memory가 역할별로 나뉘어 있다.
- `tools.yaml`과 `scenarios.yaml`로 도구와 workflow를 선언적으로 관리한다.
- evidence id와 claim 구조가 있어 결과 추적성이 좋다.
- LLM이 없더라도 heuristic mode로 동작한다.
- 로컬 코드 분석과 웹 타깃 검증을 연결할 수 있다.
- MCP audit가 별도 기능으로 들어가 있어 최신 LLM tooling 보안 주제와 연결된다.
- 테스트가 549개 있고 현재 전체 통과한다(2026-07-20 네트워크 하드닝 기준).

## 8. 현재 구조상 약점 또는 개선 포인트

### 8.1 orchestrator와 planner가 너무 큼

`core/orchestrator.py`와 `core/planner.py`가 많은 책임을 가지고 있다.

현재 orchestrator는 다음을 모두 담당한다.

- scope 확인
- plan 실행
- 병렬 실행
- runlog 기록
- evidence 저장
- candidate 생성
- verification loop
- handoff artifact 생성
- report 저장
- latest sync

장기적으로는 다음처럼 나누는 것이 좋다.

```text
RunSession
PlanExecutor
EvidenceRecorder
VerificationLoop
ArtifactWriter
HandoffCoordinator
```

### 8.2 heuristic verification은 품질 판단에 한계가 있음

LLM 설정이 없으면 verification은 실행 성공률, report 구조, evidence 존재 여부 중심으로 점수를 낸다.

이 방식은 “도구가 잘 돌았는가”는 볼 수 있지만, “진짜 취약점인가”는 약하게 본다. 따라서 실제 취약점 품질을 보려면 LLM role 설정 또는 rule-based verifier 강화가 필요하다.

### 8.3 CTF/Dreamhack 특화 신호가 일부 섞여 있음

HTTP runner에는 `flag{}`, `dreamhack{}`, SQL error, `/doc/<id>`, privileged document 같은 CTF 친화적 힌트가 들어 있다.

졸작 demo나 wargame에는 강점이지만, 범용 기업 환경 scanner로 확장하려면 profile별 signal pack으로 분리하는 것이 좋다.

```text
signal_packs/
├── generic_web.py
├── ctf_wargame.py
├── mcp.py
└── api_exposure.py
```

### 8.4 agent_shell의 안전성과 유용성 사이 trade-off

`agent_shell`은 강력하지만 high_risk로 분류된다. safe profile에서는 기본 차단될 수 있으므로, repo 분석이나 PoC 자동화 성능은 profile 설정에 영향을 많이 받는다.

더 안정적으로 가려면 shell command를 줄이고 structured action을 늘리는 방향이 좋다.

예:

```text
read_file
search_text
run_pytest
http_request
form_submit
repo_index
symbol_search
```

## 9. 발표에서 강조할 만한 포인트

SAGE의 차별점은 “LLM 보안 에이전트”라는 말보다 다음 문장으로 설명하는 것이 더 정확하다.

> SAGE는 허가된 버그바운티/워게임 표적에서 보안 도구 실행 결과를 evidence로 구조화하고,
> scope와 네트워크 예산을 강제한 채 그 evidence를 후보 취약점 큐와 검증 루프로 연결하는
> 보안 오케스트레이터다.

발표에서 강조하기 좋은 키워드는 다음이다.

- Evidence-first security automation
- Candidate-driven CRS
- Context-first exploitation
- Verification feedback loop
- Model-to-model handoff artifacts
- MCP-aware audit workflow
- Safe PoC gating with baseline/test/diff evidence

## 10. 최종 요약

SAGE의 전체 구조는 다음 한 줄로 정리할 수 있다.

```text
Plan -> Execute -> Observe -> Store Evidence -> Build Candidates -> Verify -> Handoff/Report
```

특별한 점은 단순히 도구를 많이 붙인 것이 아니라, 실행 결과를 evidence와 candidate라는 중간 표현으로 정규화한다는 점이다.

이 덕분에 SAGE는 다음 질문에 답할 수 있다.

- 어떤 도구가 어떤 증거를 만들었는가?
- 그 증거는 어떤 취약점 후보를 뒷받침하는가?
- 후보의 score와 missing evidence는 무엇인가?
- 검증자는 왜 pass/fail을 판단했는가?
- PoC는 어떤 안전 제약 아래 실행되었는가?
- 최종 report와 handoff artifact로 재현 가능한가?

즉 SAGE의 차별성은 “스캔 자동화”보다 “증거 기반 보안 탐색 workflow”에 있다.
