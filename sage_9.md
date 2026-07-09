# SAGE 수정사항 정리

## 개요

이번 작업에서는 SAGE를 단순 표면 스캔 도구가 아니라, 다음 흐름까지 수행할 수 있는 방향으로 확장했다.

- LLM 역할 분리
- OpenAI / Claude 설정 안정화
- `llm-check` 진단 개선
- TUI 입력/표시/채팅/컨텍스트 개선
- verifier 기반 재계획 루프 추가
- 웹 타깃과 로컬 코드베이스를 한 런에서 함께 분석하는 하이브리드 흐름 추가
- PoC 스크립트 생성/실행을 위한 `agent_shell` 활용 범위 확장


## 1. LLM 설정 및 클라이언트 정리

### 1-1. 기본 모델 및 provider 정리

- 프로젝트 기본값에서 `qwen` 계열 기본 모델 의존을 제거했다.
- OpenAI 계열 기본 모델을 Codex 계열로 맞췄다.
- `SAGE_LLM_*`, `SAGE_PLANNER_LLM_*`, `SAGE_CHAT_LLM_*`, `SAGE_VERIFY_LLM_*`, `SAGE_REVIEW_PRIMARY_LLM_*`, `SAGE_POC_LLM_*` 역할을 분리했다.

### 1-2. `.env` 로딩 개선

- 홈 디렉터리 등 프로젝트 바깥에서 실행하더라도 프로젝트 루트의 `.env`를 읽도록 수정했다.
- `python3 -m sage.app.cli ...` 실행 시 현재 디렉터리뿐 아니라 프로젝트 루트 `.env`도 탐색하게 했다.

### 1-3. OpenAI / Anthropic 호환 처리

- OpenAI GPT-5 / Codex / `o1` / `o3` / `o4` 계열은 `v1/chat/completions`가 아니라 `v1/responses`를 사용하도록 수정했다.
- 해당 모델들에 대해 지원하지 않는 `temperature` 파라미터는 전송하지 않도록 했다.
- Anthropic OpenAI-compatible endpoint (`https://api.anthropic.com/v1/`)를 지원하도록 수정했다.
- Anthropic 호환 endpoint에서는:
  - `/models` probe를 강제하지 않도록 수정
  - `response_format={"type":"json_object"}` 같은 OpenAI 전용 형식을 제거

### 1-4. `llm-check` 개선

- `configured`, `resolved`, `response`를 분리해 보여주도록 수정했다.
- 역할별 확인이 가능하도록 `llm-check --role planner|verify|review|poc|chat|shared`를 추가했다.
- `GET /models` probe에도 Authorization 헤더가 붙도록 수정했다.


## 2. Planner / Verifier 구조 변경

### 2-1. planner 우선순위 조정

- 기존의 heuristic 중심 후속 계획에서 LLM 우선 구조로 바꿨다.
- 현재 원칙은:
  - LLM이 유효한 다음 step을 주면 그걸 사용
  - LLM이 실패하거나 빈 결과일 때만 heuristic fallback

### 2-2. 반복 탐색 축소

- 동일 endpoint / query 변형에 대한 중복 follow-up을 줄였다.
- `browser_visit`가 무조건 루트(`/`)를 다시 보지 않도록 수정했다.
- 같은 step에서 `http_request`, `browser_visit`가 과도하게 반복 생성되는 현상을 완화했다.

### 2-3. 고신호 엔드포인트 우선 검증

- `/command`, `/login`, `/graphql`, `/sqli`, `/ssti`, `/lfi`, `/ssrf` 같은 고신호 엔드포인트를 찾으면 일반 재방문보다 검증 payload 중심 step을 우선 제안하도록 조정했다.

### 2-4. verifier-driven loop 추가

- run 종료 후 Claude verifier가 `fail`과 `next_actions`를 반환하면 끝내지 않고,
  - verifier 피드백을 instruction으로 재구성
  - Codex planner에 다시 전달
  - 추가 step을 자동 생성해 이어서 실행
하도록 orchestrator에 루프를 추가했다.

- 루프 상한은 `SAGE_VERIFY_DRIVEN_MAX_LOOPS`로 제어한다.


## 3. Verifier 파이프라인 개선

### 3-1. raw evidence -> summary LLM -> Claude verifier

기존 문제:

- verifier에 바로 압축된 evidence를 넘겨서
- 실제 raw response body에 들어 있던 중요한 증거를 놓치는 경우가 있었다.

수정 후 구조:

1. raw evidence bundle 생성
2. `SAGE_LLM`으로 raw response 전체를 요약
3. 요약된 `evidence_summary`만 Claude verifier 단계에 전달
4. Claude가 최종 판정

즉 지금 verifier는 raw stdout/stderr를 직접 간단히 잘라 넣는 구조가 아니라,
먼저 요약 LLM이 증거를 정리한 다음 그 결과를 검증 LLM이 읽는 구조다.

### 3-2. LLM 에러 내성 개선

- malformed JSON 응답이 와도 무조건 스캔 전체가 죽지 않도록 `LLMClientError`로 감싸서 fallback 가능하게 수정했다.
- verifier stage 결과가 schema에 맞지 않으면 heuristic fallback이나 text recovery를 시도하도록 유지했다.


## 4. 실행 결과 / 증거 처리 개선

### 4-1. HTTP 응답 본문 기반 증거 보강

- `/command` 같은 명령 실행형 엔드포인트에서 응답 body 안의 실제 명령 출력 흔적을 더 잘 감지하도록 개선했다.
- 예:
  - `uid=...`
  - `/etc/passwd`
  - `COMMAND_INJECTION_TEST`
  - ping 결과와 함께 나온 shell marker

이런 경우 `vuln:command_execution_output`, `capability:shell_command_execution` 류 observation을 올리도록 보강했다.

### 4-2. 보고서와 verifier 입력 강화

- report에 stdout/stderr 요약이 더 잘 남게 조정했다.
- verifier가 실제 증거를 놓치지 않도록 summary/evidence 경로를 강화했다.


## 5. TUI 개선

### 5-1. 입력 필드 구조 변경

초기:

- `Target`
- `Chat`

중간:

- `Target`
- `Command`
- `Chat`

최종:

- `Target`
- `Context`
- `Command`
- `Chat`

설명:

- `Target`: 웹 URL, 로컬 파일, 로컬 repo
- `Context`: 웹 타깃과 함께 볼 로컬 코드베이스 경로
- `Command`: 스캔 의도, PoC 목표, flag 획득 지시
- `Chat`: 실행 중 결과에 대한 질의

### 5-2. 키 입력 개선

- `q`는 `Command` 포커스에서만 종료되도록 유지
- 기존에는 `r`가 전역 refresh 키라서 입력이 안 됐는데, 수정 후:
  - `r`는 정상 입력 문자
  - refresh는 `Ctrl+R` 또는 `F5`

### 5-3. 긴 입력 / 한글 경로 렌더링 수정

- 긴 경로나 한글이 들어가면 제목줄 문자나 이전 프레임 문자가 입력칸에 섞여 보이던 문제를 수정했다.
- 입력칸은 display-width 기준으로 오른쪽 tail만 보여주도록 바꿨다.

### 5-4. 로컬 경로 분류 수정

문제:

- 존재하지 않는 로컬 경로나 `./padding`, `/Users/...` 같은 경로가 자동으로 `http://...` 웹 타깃으로 승격되던 문제

수정:

- `./`, `../`, `/`, `~`로 시작하는 값은 로컬 경로 패턴으로 우선 판단
- 잘못된 `http:///Users/...` 같은 입력도 웹으로 통과시키지 않도록 수정

### 5-5. TUI 정보 표시 개선

- `Timeline`에 실제 액션 요약을 추가했다.
  - 예: `POST 127.0.0.1:5055/command body=host=127.0.0.1; id`
- `Verification` 패널에 `confirmed:` 섹션을 추가해서, 검증 LLM이 확정한 핵심 근거를 바로 볼 수 있게 했다.
- `Findings`에서는 `vuln`, `capability`, `exposure`를 앞쪽에 배치해 중요한 취약점 신호가 먼저 보이게 했다.


## 6. 로컬 repo / 웹 하이브리드 분석

### 6-1. 문제의식

웹 타깃만 보면 실제 서비스 동작은 잡히지만 내부 로직을 놓치고,
repo만 보면 코드 구조는 잡히지만 실제 서비스 기반 PoC가 약하다.

그래서 한 런에서 둘 다 봐야 할 필요가 있었다.

### 6-2. 현재 구현

이제 TUI에서:

- `Target>` 에 웹 URL
- `Context>` 에 로컬 repo 경로

를 같이 주면,

1. 웹 런 수행
2. 같은 instruction으로 repo 런 수행
3. repo evidence / claims / KG를 웹 런에 병합
4. 병합된 `runlog`, `report`, `verification`을 다시 생성

하는 방식으로 동작한다.

즉 verifier는 웹 결과와 로컬 코드 분석 결과를 한 번에 보고 판정할 수 있다.


## 7. PoC 스크립트 생성/실행 확장

### 7-1. repo 타깃

repo 타깃은 `Command>`에 지시가 있으면 TUI에서 `exploit` 프로필로 승격되도록 바꿨다.

그래서 이제:

- `repo_index`
- `symbol_search`
- `agent_shell`

을 조합해서

- 로컬 앱 실행
- helper script 생성
- `solve.py` 작성
- 스크립트 실행

같은 흐름을 planner가 제안할 수 있다.

### 7-2. 웹 타깃

웹 타깃도 `Command>`에 다음 키워드가 있으면 `exploit` 프로필로 승격되도록 바꿨다.

- `poc`
- `solve`
- `flag`
- `exploit`
- `script`
- `helper`
- `agent_shell`

즉 웹 스캔 중에도 필요하면 `agent_shell`을 이용해 PoC 스크립트를 만들고 실행할 수 있는 방향으로 확장했다.

### 7-3. `artifact_root` placeholder 추가

planner의 `command` 템플릿에서 다음 placeholder를 사용할 수 있게 했다.

- `{target}`
- `{host_target}`
- `{web_target}`
- `{artifact_root}`

`{artifact_root}`는 대략 다음 경로를 가리킨다.

`artifacts/<safe_target>/poc`

그래서 planner가 웹/레포 어디서든:

- `mkdir -p {artifact_root}`
- `printf ... > {artifact_root}/solve.py`
- `python3 {artifact_root}/solve.py`

같은 PoC 흐름을 만들 수 있다.

### 7-4. `agent_shell` 다중 step 허용

기존에는 `agent_shell`을 한 번 쓴 뒤 tool 이름만 같으면 다음 명령 step이 막힐 수 있었다.

수정 후에는:

- tool 이름이 아니라 step signature 기준으로 중복 제거
- 서로 다른 명령이면 여러 개의 `agent_shell` step 허용

즉 PoC 과정에서:

1. 디렉터리 생성
2. 스크립트 파일 작성
3. 스크립트 실행

같은 다단계 흐름이 가능해졌다.


## 8. 현재 사용 방법

### 8-1. 웹만 볼 때

```text
Target> http://127.0.0.1:5055
Context>
Command> validate /command and build a poc if needed
```

### 8-2. repo만 볼 때

```text
Target> /Users/unreal/Documents/졸작/padding
Context>
Command> run the app locally, analyze the crypto flow, build a solve.py, and try to recover the flag
```

### 8-3. 웹 + 로컬 코드베이스 같이 볼 때

```text
Target> http://127.0.0.1:5055
Context> /Users/unreal/Documents/졸작/padding
Command> use the local codebase as context, build a poc script if needed, and try to recover the flag
```


## 9. 한계와 다음 작업 후보

### 현재 한계

- 웹+repo 하이브리드 분석은 현재 TUI 경로 중심이다.
- `Context`는 아직 TUI 전용이며 CLI 전반 옵션으로 일반화되진 않았다.
- PoC 스크립트 생성은 planner가 제안할 수 있게 되었지만, 아직 `poc/solve.py` 산출물 규약과 전용 UI는 약하다.
- verifier는 PoC 생성/실행 결과를 더 구조적으로 읽도록 추가 개선 여지가 있다.

### 다음 작업 후보

1. `artifacts/<target>/poc/` 전용 산출물 규약 정리
2. `solve.py`, `stdout.txt`, `stderr.txt`, `README.md` 자동 저장
3. TUI에 `PoC` 패널 추가
4. verifier가 `poc artifacts`를 별도 섹션으로 읽도록 확장
5. CLI에서도 `--context <repo>` 옵션 지원


## 10. 테스트 상태

주요 수정 후 확인한 테스트:

- `tests/test_core/test_verifier.py`
- `tests/test_core/test_orchestrator.py`
- `tests/test_app/test_tui.py`
- `tests/test_planner/test_agentic_planner.py`
- `tests/test_planner/test_repo_plan.py`

최근 기준으로 TUI / planner 관련 회귀 테스트는 통과 상태다.
