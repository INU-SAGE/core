# SAGE 발표자료 구성안 (슬라이드 + 대본)

## 발표 개요
- 발표 목적: SAGE가 무엇을 해결하고, 어떤 구조로, 어떤 방식으로 동작하는지 설명
- 발표 대상: 보안 자동화/에이전트형 스캐닝에 관심 있는 개발자/심사자
- 권장 시간: 10~15분

---

## 슬라이드 1. 제목 / 문제정의
### 슬라이드 핵심 내용
- 제목: `SAGE: Agentic Security Orchestrator`
- 문제: 도구가 많아도 "순서/정책/증거"가 없으면 자동화 품질이 낮음
- 목표: 안전한 범위 안에서, 상황 기반으로 다음 도구를 고르는 보안 자동화

### 발표 대본
"기존 보안 점검 자동화는 도구 실행 자체는 쉽지만, 어떤 순서로 돌릴지, 위험한 동작을 어떻게 통제할지, 결과를 어떻게 증거화할지가 약한 경우가 많습니다. SAGE는 이 세 가지를 동시에 해결하기 위해 만든 Agentic 오케스트레이터입니다."

---

## 슬라이드 2. 한눈에 보는 아키텍처
### 슬라이드 핵심 내용
- 흐름: `CLI -> Orchestrator -> Planner -> Runtime -> Parsers -> Memory(KG/Evidence) -> Report/Verify`
- 핵심 디렉터리:
  - `app/`, `core/`, `execution/`, `parsers/`, `memory/`, `reporting/`, `registry/`, `llm/`

### 발표 대본
"진입점은 CLI이고, 오케스트레이터가 세션 전체를 관리합니다. 플래너가 다음 액션을 결정하고, 런타임이 실제 도구를 실행합니다. 결과는 파서에서 표준 observation으로 변환되고, Memory 계층에 축적됩니다. 마지막으로 리포트와 검증 결과를 생성합니다."

---

## 슬라이드 3. 구성 요소별 역할
### 슬라이드 핵심 내용
- `app/cli.py`: `run`, `verify`, `tools`, `tui` 명령 제공
- `core/orchestrator.py`: 세션 루프, 정책 적용, 스냅샷/리포트 산출
- `core/planner.py`: 에이전트형 다음 스텝 선택(LLM + 휴리스틱 폴백)
- `execution/runner.py`: local/container/remote 실행 우선순위 및 캐시
- `memory/evidence_store.py`, `memory/kg.py`: 증거 레저와 지식 그래프
- `core/verifier.py`: 점수화 및 pass/fail 판단

### 발표 대본
"SAGE의 핵심은 orchestrator와 planner의 분리입니다. 오케스트레이터는 '실행 통제'를 하고, 플래너는 '의사결정'을 담당합니다. 즉, 실행 엔진과 판단 엔진이 분리되어 구조가 명확합니다."

---

## 슬라이드 4. 도구 레지스트리 기반 확장 방식
### 슬라이드 핵심 내용
- 모든 도구는 `registry/tools.yaml`에 선언
- 카테고리: `recon`, `web`, `api`, `infra`, `privesc`
- 예시 도구:
  - Recon: `subfinder`, `naabu`, `httpx`, `whatweb`, `katana`, `linkfinder`
  - Web: `dalfox`, `xsstrike`, `sqlmap`, `tplmap`, `ffuf`, `dirsearch`
  - API: `inql`, `clairvoyance`
  - Infra: `testssl`
  - PrivEsc: `linpeas`

### 발표 대본
"SAGE는 코드에 도구를 하드코딩하지 않고, 레지스트리로 관리합니다. 그래서 도구 추가는 YAML 등록과 파서 추가만으로 확장이 가능합니다."

---


## 슬라이드 6. 안전장치와 통제 전략
### 슬라이드 핵심 내용
- `profile`: `safe`, `normal`, `exploit`
- `force` 없으면 high-risk/destructive 도구 차단
- `scope_guard`로 허용 범위 외 타깃 차단
- 중복 방지:
  - `completed_tools` + `pending_tools` 관리
  - 동일 도구 반복 추가 차단

### 발표 대본
"Agentic 시스템에서 가장 중요한 건 통제입니다. SAGE는 profile 기반 정책 게이트, 스코프 제한, 중복 실행 방지를 통해 에이전트가 무작위로 확장되지 않게 제어합니다."

---

## 슬라이드 7. 실행 파이프라인 (실제 런타임)
### 슬라이드 핵심 내용
- 실행 우선순위: `local -> container -> remote`
- timeout / 캐시(TTL) / 러너 실패시 fallback 처리
- 파서 출력을 표준 observation으로 정규화

### 발표 대본
"실행은 단순 subprocess가 아니라, 러너 우선순위와 캐시를 포함한 런타임 계층으로 구성돼 있습니다. 같은 스텝은 캐시 재사용이 가능하고, 로컬 실패 시 컨테이너로 우회할 수 있습니다."

---

## 슬라이드 8. 결과물과 추적 가능성
### 슬라이드 핵심 내용
- 산출물: `artifacts/<target>/`
  - `report.md`, `report.html`
  - `runlog.json`, `runlog.summary.md`
  - `snapshot.json` (resume)
  - `verification.json`, `verification.md`
- Evidence와 Claim으로 "왜 이런 결론인지" 추적 가능

### 발표 대본
"결과는 보고서만 남기지 않고, 실행 로그와 증거, 클레임까지 함께 남깁니다. 그래서 나중에 '왜 이 판단이 나왔는가'를 재검증할 수 있습니다."

---

## 슬라이드 9. 데모 시나리오
### 슬라이드 핵심 내용
- 도구 확인:
  - `python3 -m sage.app.main tools`
- 에이전트 실행:
  - `python3 -m sage.app.main run localhost --profile safe --scan-mode deep --instruction "graphql과 xss 중심"`
- 검증 포함 실행:
  - `python3 -m sage.app.main verify localhost --profile safe --scan-mode balanced --instruction "tls misconfig 중심"`
- TUI:
  - `python3 -m sage.app.main tui localhost`

### 발표 대본
"데모에서는 먼저 tools 명령으로 연결된 도구를 확인하고, instruction을 바꿔가며 플래너가 어떤 다음 스텝을 제안하는지 보여주겠습니다. 마지막으로 verification 점수와 아티팩트를 통해 결과를 확인합니다."

---

## 슬라이드 10. 차별점 / 한계 / 다음 계획
### 슬라이드 핵심 내용
- 차별점:
  - 도구 실행기가 아니라 "의사결정형" 오케스트레이터
  - 정책/범위/증거를 기본으로 내장
- 한계:
  - LLM 품질/가용성 의존
  - parser coverage/정밀도 추가 개선 필요
- 다음 계획:
  - 도메인별 planning prompt 템플릿 강화
  - risk scoring 세분화
  - e2e benchmark 시나리오 추가

### 발표 대본
"SAGE는 단순 자동 실행이 아니라, 통제 가능한 에이전트형 보안 실행기라는 점이 핵심입니다. 앞으로는 플래너의 도메인별 전략을 강화하고, 평가 벤치마크를 늘려 실제 현업 품질로 끌어올릴 계획입니다."

---

## 부록 A. 질문 대응용 한 줄 답변
- Q: 왜 시나리오 고정이 아닌가?
  - A: 실제 타깃 상태가 매번 다르기 때문에 관측값 기반 동적 선택이 효율적입니다.
- Q: 에이전트 오동작은 어떻게 막나?
  - A: profile 정책, scope guard, high-risk 차단, 중복 방지로 통제합니다.
- Q: 실패하면?
  - A: LLM 실패 시 휴리스틱 플래너로 자동 폴백합니다.
- Q: 결과 신뢰성은?
  - A: Evidence/Claim/Runlog를 남겨 사후 검증 가능한 구조입니다.

## 부록 B. 발표용 키 메시지 3개
1. SAGE는 "도구 모음"이 아니라 "판단 가능한 오케스트레이터"다.
2. 정책/범위/증거를 기본으로 한 안전한 에이전트 실행 모델이다.
3. instruction + observation 기반으로 실시간에 가깝게 다음 액션을 선택한다.
