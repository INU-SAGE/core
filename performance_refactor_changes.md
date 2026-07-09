# 성능 리팩토링 수정 내역

작성일: 2026-06-20

## 범위

이번 문서는 내부 파일 분석 후 진행한 성능 및 재현성 중심 리팩토링 수정사항을 정리한 것이다.

이번 작업에서 하지 않은 것:

- LLM 모델 교체
- Hugging Face 연동 코드 추가
- 대규모 아키텍처 변경
- 기존 미커밋 변경 되돌리기

## 외부 참고 판단

### Hugging Face LLM 연동 가능성

Hugging Face LLM을 붙이는 것은 가능해 보인다.

이유:

- SAGE의 `LLMClient`는 이미 OpenAI 호환 Chat Completions 방식의 호출 구조를 갖고 있다.
- Hugging Face는 OpenAI 호환 라우터 엔드포인트를 문서화하고 있다.
- 대표 엔드포인트는 다음과 같다.

```text
https://router.huggingface.co/v1
```

따라서 선택한 Hugging Face 모델과 provider가 chat completion 동작을 지원한다면, 코드 수정 없이 환경변수 설정만으로 붙일 수 있는 구조다.

다만 이번 요청에서는 LLM 변경은 하지 말라고 했기 때문에 실제 연동 코드는 추가하지 않았다.

### Robo Duck 참고 내용

웹 검색으로 확인한 공개 자료 기준, 사용자가 말한 RoboDuck은 Theori의 공개 AIxCC 아카이브에 있는 `AIxCC AFC CRS - "Robo Duck"`이다.

참고한 저장소:

```text
theori-io/aixcc-afc-archive
```

SAGE에 참고할 만한 방향:

- 취약점 후보를 큐로 관리한다.
- 실행 결과와 증거를 산출물로 남긴다.
- 분석, triage, 검증, proof/result 생성을 분리한다.
- LLM을 무제한으로 많이 호출하는 구조는 피한다.

주의할 점:

- Robo Duck은 AIxCC 대회 환경과 큰 LLM 예산을 전제로 만든 CRS다.
- SAGE는 로컬 우선 도구이므로, 그대로 복제하기보다 후보 기반 triage와 증거 중심 실행 흐름만 참고하는 편이 맞다.

## 수정 파일

### `execution/runner.py`

실행 결과 캐시를 메모리에 유지하도록 수정했다.

기존 동작:

- `.sage_cache/results.json`을 실행 단계마다 다시 읽을 수 있었다.

변경 후:

- `ExecutionRuntime` 인스턴스 안에 `_cache`를 둔다.
- 캐시 파일은 한 번 읽고 이후에는 메모리 값을 재사용한다.
- 저장 시 메모리 캐시와 디스크 캐시를 같이 갱신한다.

기대 효과:

- scan step이 많을 때 반복 파일 I/O 감소
- 캐시 조회 비용 감소

### `execution/local_runner.py`

로컬 도구 파서 로딩 결과를 캐싱하도록 수정했다.

기존 동작:

- 파서 모듈 import가 반복될 수 있었다.
- `inspect.signature(parser)`도 반복 호출됐다.

변경 후:

- parser path 기준으로 parser 함수와 인자 개수를 캐싱한다.

기대 효과:

- 같은 도구 파서를 여러 번 실행할 때 오버헤드 감소
- local runner 반복 실행 성능 개선

### `execution/code_runner.py`

위험 심볼 계산 중복을 제거했다.

기존 동작:

- `top_risky_symbols()`를 observation 생성용으로 한 번 호출했다.
- summary 생성용으로 다시 한 번 호출했다.

변경 후:

- 한 번 계산한 `risky_symbols`를 observation과 summary에서 같이 사용한다.

기대 효과:

- repository index 실행 시 중복 계산 감소

### `core/orchestrator.py`

오케스트레이터 hot path 일부를 정리했다.

변경 내용:

- known value 탐지용 regex를 함수 내부에서 매번 compile하지 않고 모듈 상수로 이동했다.
- `__import__("os")` 동적 import를 일반 `import os`로 바꿨다.
- `_exploit_phase()`에서 `evidence.to_list()`를 여러 번 호출하던 부분을 한 번만 호출하도록 줄였다.

기대 효과:

- 반복 regex compile 제거
- evidence list 복사 횟수 감소
- 코드 가독성 개선

### `core/budget.py`

타입 주석 오타를 수정했다.

기존:

```python
) -> "RoboDuckLiteBudget":
```

변경:

```python
) -> "CandidateCRSBudget":
```

기대 효과:

- 타입체커와 문서화 정확도 개선

### `Makefile`

테스트 실행 명령을 바꿨다.

기존:

```make
pytest -q
```

변경:

```make
python3 -m pytest -q
```

이유:

- 현재 환경에서 직접 `pytest -q`를 실행하면 `tests` 패키지 import 실패가 발생했다.
- `python3 -m pytest -q`는 같은 테스트를 정상적으로 수집하고 실행했다.

### `scripts/release_check.sh`

릴리즈 체크 스크립트의 테스트 명령도 `Makefile`과 동일하게 변경했다.

기존:

```sh
pytest -q
```

변경:

```sh
python3 -m pytest -q
```

이유:

- 릴리즈 체크도 로컬에서 통과하는 인터프리터 경로를 사용해야 한다.
- `make test`와 `release_check`의 테스트 실행 방식이 일관된다.

## 검증 결과

아래 명령을 실행했고 모두 통과했다.

```bash
python3 -m compileall -q app core execution memory reporting sage llm parsers registry targets utils codeintel
python3 -m pytest -q
make test
./scripts/release_check.sh
```

테스트 결과:

```text
204 passed
```

## 정리

이번 수정은 기능 추가가 아니라 성능과 재현성을 위한 작은 리팩토링이다.

주요 개선점:

- 실행 캐시 파일 I/O 감소
- 로컬 파서 반복 로딩 비용 감소
- 코드 인덱싱 중복 계산 감소
- 오케스트레이터 반복 작업 일부 정리
- 테스트 실행 경로 안정화

