# OpenClaw 통합 설계안

## 목적

이 문서는 `openclaw`를 SAGE에 붙일 때, 현재 아키텍처를 크게 흔들지 않으면서 현실적으로 통합하는 방안을 정리한 문서다.

아직 `openclaw`의 정확한 배포 형태와 CLI 계약이 확정되지 않았으므로, 아래 두 경우를 전제로 설계한다.

- `openclaw`가 독립 실행 가능한 CLI 도구다.
- `openclaw`가 자체적인 에이전트/오케스트레이션 흐름을 포함할 수 있다.

이 설계안은 첫 번째 경우를 권장 경로로 보고, 두 번째 경우는 제한적으로만 허용하는 방향으로 정리한다.

## 현재 SAGE 구조에서 중요한 제약

SAGE는 이미 오케스트레이션의 핵심 축을 가지고 있다.

- `app/cli.py`: 사용자 명령 진입점
- `core/orchestrator.py`: 세션 실행, 정책 검사, 증거 저장, 리포트 생성
- `core/planner.py`: 기본 계획 수립과 결과 기반 후속 스텝 확장
- `registry/tools.yaml`: 도구 레지스트리와 설치 정보
- `execution/local_runner.py`, `execution/container_runner.py`: 실제 명령 실행
- `parsers/*`: 표준 observation 형태로 정규화
- `memory/evidence_store.py`, `memory/kg.py`: evidence 및 KG 축적

즉, 지금 SAGE 자체가 이미 상위 오케스트레이터다. 여기 안에 또 다른 오케스트레이터를 통째로 넣으면 아래 책임이 겹친다.

- 정책 통제
- 범위(scope) 통제
- 재시도 및 fallback 제어
- 결과 정규화
- 증거 추적성과 보고서 일관성

## 결론부터

권장 방향:

- `openclaw`를 SAGE가 관리하는 개별 도구 또는 능력(capability)으로 붙인다

기본적으로 비권장:

- `openclaw`를 SAGE 내부의 또 다른 자율 오케스트레이터로 중첩한다

정리하면, SAGE는 계속 아래를 책임져야 한다.

- 언제 `openclaw`를 실행할지
- 어떤 대상과 옵션으로 실행할지
- 현재 profile/policy에서 허용되는지
- 결과를 어떤 observation/claim으로 바꿀지

반대로 `openclaw`는 아래만 맡는 게 맞다.

- 자기 스캔/분석 기능 수행
- SAGE가 파싱할 수 있는 형태로 결과 출력

## 통합 방식 후보

### 1안: 도구 래퍼 방식

가장 권장하는 방식이다.

구성:

- `registry/tools.yaml`에 `openclaw` 항목 추가
- `local` 또는 `container` runner로 실행
- 전용 parser 추가
- 필요하면 planner에서 조건부로만 선택되게 연결

장점:

- 현재 구조를 거의 안 건드린다
- policy, scope guard, evidence 흐름을 그대로 유지할 수 있다
- 끄기 쉽고 테스트하기 쉽다
- 보고서와 KG 연동이 자연스럽다

단점:

- `openclaw`가 안정적인 CLI 인터페이스를 제공해야 한다
- 내부 동작이 너무 크고 복잡하면 observation 단위 정규화가 애매할 수 있다

### 2안: 외부 하위 오케스트레이터 방식

`openclaw`가 자체적으로 agent loop를 가진 프레임워크일 때만 제한적으로 고려할 수 있다.

구성:

- SAGE가 `openclaw`를 한 번 실행한다
- SAGE는 내부 세부 단계는 모르고 최종 결과만 받는다
- parser는 최종 요약 결과만 뽑아낸다

장점:

- 초기에 붙이는 속도는 빠를 수 있다

단점:

- 내부 단계별 provenance가 약해진다
- 어떤 위험 동작이 있었는지 SAGE가 세밀하게 통제하기 어렵다
- evidence/KG 품질이 떨어진다
- 디버깅이 불편해진다

결론:

- 1안이 불가능할 때만 임시로 고려한다

## 권장 아키텍처

### 1. 레지스트리 계층

`registry/tools.yaml`에 `openclaw`를 새 도구로 추가한다.

최소 필요 정보:

- `category`
- `summary`
- `install`
- `runners.local`
- 필요 시 `runners.container`
- `parser`
- `policy`
- `outputs`

예시 형태:

```yaml
openclaw:
  category: recon
  summary: "OpenClaw 분석 기능"
  install:
    method: pip
    package: "openclaw"
    bin: "openclaw"
  runners:
    local:
      command: "openclaw"
      args: ["scan", "--target", "{target}", "--format", "json"]
  parser: "parsers.recon.openclaw"
  policy:
    destructive: false
    high_risk: false
  outputs:
    - type: "endpoint"
      field: "url"
      confidence: 0.65
    - type: "service"
      field: "fingerprint"
      confidence: 0.7
    - type: "vuln"
      field: "finding"
      confidence: 0.7
```

위 예시는 형식 예시일 뿐이고, 실제 CLI 옵션과 결과 필드는 `openclaw`의 실제 인터페이스를 확인한 뒤 맞춰야 한다.

### 2. 파서 계층

예상 파일:

- `parsers/recon/openclaw.py`

파서 책임:

- stdout/stderr 파싱
- 결과를 SAGE observation 형식으로 정규화
- 원문 출력은 기존 evidence 파이프라인을 통해 그대로 보존

파서의 목표 출력 형태는 기존 내부 계약과 맞춰야 한다.

```python
{
    "observations": [
        {"type": "endpoint", "value": "/admin", "confidence": 0.65},
        {"type": "service", "value": "nginx", "confidence": 0.70},
    ]
}
```

가장 좋은 경우는 `openclaw`가 JSON 같은 구조화된 출력을 제공하는 경우다. 사람이 읽는 텍스트만 나온다면 일단은 텍스트 파서를 붙일 수는 있지만, 그건 임시 연결로 보는 게 맞다.

### 3. 플래너 계층

처음부터 기본 부트스트랩 경로에 `openclaw`를 무조건 넣는 건 추천하지 않는다.

초기 권장 규칙:

- `deep` 모드에서만 선택
- 특정 instruction 태그가 있을 때만 선택
- 앞선 recon 결과가 특정 조건을 만족할 때만 추가

예시:

- API 분석 의도가 감지되면 `openclaw` 추가
- 흥미로운 웹 엔드포인트가 발견되면 `openclaw` 추가
- 기존 도구와 역할이 겹치면 무조건 병렬 추가하지 말고 fallback 또는 대체재로 배치

이유:

- 스캔 소음 증가 방지
- 중복 실행 방지
- `quick`, `balanced` 모드의 응답성 유지

### 4. 정책 계층

기본 활성화 전에 반드시 아래를 분류해야 한다.

- destructive 여부
- high-risk 여부
- 인증/세션 필요성
- 요청량과 노이즈 수준

만약 `openclaw`가 적극적 exploit, mutation, credential replay, 과격한 fuzzing을 포함한다면 최소한 아래처럼 잡아야 한다.

- `high_risk: true`

상태 변경 가능성이 있다면 아래처럼 잡아야 한다.

- `destructive: true`

정확히 모르겠으면 느슨하게 열지 말고, 더 보수적으로 잠그는 게 맞다.

### 5. 설치 계층

설치가 기존 installer가 지원하는 방식이면 구조 변경은 거의 필요 없다.

가능한 경우:

- `pip`
- `go`
- `git`
- `download`

설치 방식이 특이하더라도, 초기에 installer를 크게 키우는 것보다 최소 래퍼만 두는 편이 낫다. 실제 활용 가치가 증명된 뒤 확장해도 늦지 않다.

### 6. Evidence 및 Reporting 계층

파서만 제대로 만들면 보고 계층은 크게 손댈 필요가 없다.

기대 결과:

- `openclaw` 원본 stdout/stderr는 evidence에 저장된다
- 정규화된 observation은 KG에 반영된다
- claim은 기존 오케스트레이터 경로로 자동 생성된다
- report는 별도 특례 없이 결과를 포함할 수 있다

이게 `도구 래퍼 방식`을 권장하는 가장 큰 이유 중 하나다.

## 단계별 도입안

### 1단계: 가능성 확인

해야 할 일:

- `openclaw` 설치 방식 확인
- 실행 명령과 인자 구조 확인
- JSON/SARIF/plain text 등 출력 형식 확인
- 단일 스캐너인지, 자체 에이전트 프레임워크인지 확인

완료 기준:

- 샘플 타겟에 대해 재현 가능한 한 개의 실행 명령을 확보

### 2단계: 최소 도구 통합

해야 할 일:

- `registry/tools.yaml`에 항목 추가
- parser 추가
- 기존 runtime 경로로 수동 실행 확인
- observation이 evidence/KG에 반영되는지 확인

완료 기준:

- `sage run <target>` 흐름에서 일반 tool step처럼 실행 가능

### 3단계: planner 연결

해야 할 일:

- 보수적인 조건부 선택 규칙 추가
- `httpx`, `katana`, `ffuf`, `dalfox`, `sqlmap` 등과 역할 중복성 확인

완료 기준:

- `openclaw`가 진짜 신호를 더할 때만 선택됨

### 4단계: 안정화

해야 할 일:

- parser 테스트 추가
- planner 동작 테스트 추가
- policy 플래그 조정
- 운영자용 사용 가이드 정리

완료 기준:

- 특정 profile 또는 scan mode에서 기본 사용이 가능할 정도로 안정화

## 주요 위험요소

### 역할 중복

`openclaw`가 기존 도구와 비슷한 일을 하면 실행 시간만 늘고 신호는 거의 늘지 않을 수 있다.

대응:

- planner 연결 전에 기존 도구와 출력 타입을 비교해 역할을 분리한다

### 블랙박스 결과

최종 요약만 주는 도구면 observation 단위 근거가 약해진다.

대응:

- 가능하면 구조화된 출력 형식을 강제한다

### 위임에 의한 정책 우회

SAGE는 안전한 스캔이라고 생각했는데 `openclaw` 내부에서 더 공격적인 동작을 할 수 있다.

대응:

- 소개 문구가 아니라 실제 동작 기준으로 정책을 분류한다
- 검증 전에는 `safe` 기본 경로에 넣지 않는다

### 설치 마찰

설치가 무겁거나 환경 의존적이면 개발 흐름을 해칠 수 있다.

대응:

- 가능하면 local wrapper 또는 container 방식 우선
- 가치가 확인되기 전에는 installer 복잡도를 크게 늘리지 않는다

## 최종 판단

현재 기준 추천안은 아래와 같다.

- `openclaw`는 SAGE 내부 도구로 래핑해서 붙인다
- 상위 오케스트레이터처럼 중첩하지 않는다
- 구조화된 출력과 parser 계약이 확보되기 전에는 planner 기본 경로에 넣지 않는다

## 다음 구현 작업

- `openclaw`의 실제 설치 방식과 CLI 인자 확인
- 실제 출력 형식을 기준으로 observation 매핑 정의
- `registry/tools.yaml` 초안 추가
- `parsers/recon/openclaw.py` 구현
- parser 테스트 추가
- 필요 시 `deep` 모드 또는 특정 instruction 조건에서만 planner에 연결
