# SAGE RoboDuck-style CRS 개선 정리

## 목표

Theori RoboDuck의 구조를 그대로 복사하지 않고, SAGE의 메인 실행 흐름을 RoboDuck처럼 후보 중심 CRS 구조로 개선했다.
핵심은 `탐색 -> 후보 생성 -> 검증 -> PoC 실행 -> 증거 저장` 흐름을 SAGE 기본 기능으로 만드는 것이다.

## 주요 수정사항

### 1. Candidate-driven CRS 구조 추가

- 실행 중 수집한 evidence를 `BugCandidate` 큐로 변환한다.
- 후보는 취약점 종류, 대상 surface, 파라미터, 점수, 관련 evidence id를 가진다.
- 실행 결과마다 `candidates.json`을 생성해 top candidate를 저장한다.
- `--max-candidates`, `--llm-budget-usd`, `SAGE_MAX_LLM_CALLS`로 비용을 제한할 수 있다.

### 2. Codex-Claude 실행 step 양식 고정

- `ExecutionStepPacket`을 추가했다.
- 모든 runlog entry에 `execution_step` 필드를 저장한다.
- 포함 정보: step id, actor, tool, target, params, 목적, 기대 evidence, safety metadata, status.
- Codex와 Claude가 같은 실행 step 형식을 기준으로 handoff할 수 있다.

### 2-1. 기존 Codex-Claude handoff Markdown 양식

기존에 만들어둔 Markdown 기반 handoff packet 4종을 계속 사용한다.

- `sage/handoff/templates/codex_to_claude_finding.md`
  - Codex가 Claude에게 취약점 후보를 전달하는 양식
- `sage/handoff/templates/claude_to_codex_validation.md`
  - Claude가 후보를 검증하고 판단 결과를 전달하는 양식
- `sage/handoff/templates/codex_poc_plan.md`
  - Codex가 PoC 계획을 작성하는 양식
- `sage/handoff/templates/codex_poc_result.md`
  - Codex가 PoC 실행 결과와 evidence를 기록하는 양식

이 양식들은 `FindingCandidate`, `ValidationDecision`, `PocPlan`, `PocResult` 모델과 연결된다.

### 3. 파일 우선 분석 기능

- 웹 target과 로컬 파일/레포 context가 같이 있을 때, 로컬 context를 먼저 분석한다.
- 단일 파일 target이면 해당 파일을 먼저 읽고, 부모 디렉터리를 repo context로 인덱싱한다.
- CLI에서도 `--context ./app.py`로 파일/레포 우선 분석을 사용할 수 있다.

### 4. 문제 설명 입력 기능

- CLI에 `--description` 옵션을 추가했다.
- 문제 설명, 웹 사이트 설명, 챌린지 힌트를 planner instruction에 포함한다.
- TUI의 description/chat 기반 instruction 구성과 같은 방향으로 CLI도 맞췄다.
- TUI에서는 실행 중 Description/Chat 변경 사항을 `dynamic_instruction_provider`로 orchestrator에 전달한다.
- 실행 중 입력된 힌트는 현재 실행 중인 tool을 중단하지 않고, 다음 self-correction/verification follow-up step부터 반영된다.

### 5. PoC 및 wargame 흐름 보강

- `--poc`를 추가해 handoff + gated PoC 실행 흐름을 쉽게 켤 수 있게 했다.
- `--wargame`은 기존처럼 scope는 유지하되 flag/flag.txt/secret 추출을 우선한다.
- PoC 결과는 baseline/test/diff evidence와 함께 handoff artifact로 저장된다.

## 사용 예시

```bash
sage run http://localhost:5001/ --max-candidates 5 --llm-budget-usd 0.50
sage run http://localhost:5001/ --context ./app.py --description "Dreamhack token challenge" --instruction "find flag"
sage run http://localhost:5001/ --poc
sage run http://localhost:5001/ --wargame
```

## 검증 결과

```text
python3 -m pytest -q
202 passed
```

## 요약

이번 수정으로 SAGE는 단순 스캐너가 아니라, RoboDuck처럼 후보를 만들고 검증하며 PoC 증거까지 남기는 CRS 형태에 가까워졌다.
동시에 대량 LLM agent 실행은 피하고, 후보 수와 LLM 호출 수를 제한해 비용을 낮추는 방향으로 구현했다.
