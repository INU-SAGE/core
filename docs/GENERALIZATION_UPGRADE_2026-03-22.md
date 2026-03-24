# SAGE 범용화 업데이트

날짜: 2026-03-22

## 목적

SAGE를 단순한 도구 실행기에서 조금 더 범용적인 웹 보안 에이전트 형태로 바꾸는 것이 목적이었다.

이번 작업에서 목표로 둔 항목은 아래와 같다.

- 임의의 웹사이트를 구조화된 HTTP 액션으로 탐색
- 세션을 유지한 채 폼을 다시 제출
- 필요할 때 브라우저 렌더링까지 사용
- 파서 오탐 감소
- 표준 도구가 실패할 때 LLM이 직접 액션이나 커맨드를 제안
- 시스템 기본 커맨드와 충돌하지 않도록 프로젝트 전용 바이너리 우선 사용

## 주요 변경 사항

### 1. 구조화된 웹 액션 추가

추가/확장 파일:

- `execution/http_runner.py`

추가된 기능:

- `http_request`
  - 세션을 유지하는 GET/POST/JSON 요청
- `form_submit`
  - 이전에 발견한 폼을 같은 세션으로 다시 제출

HTTP 응답에서 수집하도록 확장한 관측 정보:

- 엔드포인트
- 폼
- 파라미터
- 반사 입력
- 인증 관련 경로
- 인증 신호(`401`, `403`)
- GraphQL/API 힌트
- `Content-Type`, `Server`, `X-Powered-By`, `WWW-Authenticate` 헤더 힌트
- CSRF 토큰 흔적

폼 처리 관련 보강:

- 발견한 폼 메타데이터를 런타임 메모리에 저장
- 이후 플래너 스텝에서 `action` 힌트 또는 인덱스로 해당 폼 재사용 가능
- 검색창이나 `id` 입력 같은 저위험 폼에 대해서는 직접 제출 스텝 생성 가능

### 2. 브라우저 렌더링 액션 추가

추가 파일:

- `execution/browser_runner.py`

추가된 기능:

- `browser_visit`
  - Playwright Chromium으로 페이지를 렌더링
  - 렌더링된 DOM 기준으로 링크, 폼, 파라미터, 반사값 추출

브라우저 관측 정보:

- 렌더링된 엔드포인트
- 렌더링된 폼과 파라미터
- 브라우저 입력값 반사 여부
- 렌더링된 GraphQL 힌트
- 페이지 타이틀
- `browser_rendered` 서비스 신호

### 3. 플래너 확장

수정 파일:

- `core/planner.py`

이제 LLM이 제안할 수 있는 형식:

- `tool`
- `command`
- `action=http_request`
- `action=form_submit`
- `action=browser_visit`

플래너 동작 확장:

- 기본 플랜에 루트(`/`)에 대한 `http_request` 포함
- `deep` 스캔이거나 브라우저 관련 지시어가 있으면 `browser_visit` 포함
- `login`, `auth`, `graphql`, `api`, `search`, `xss`, `sqli` 같은 흥미 경로를 따라가도록 분기
- 폼 관측이 있으면 `form_submit` 스텝 생성
- GraphQL/API 힌트가 있으면 `inql`, `clairvoyance` 분기
- 브라우저 관련 지시어가 있으면 렌더링 스텝으로 확장

### 4. 파서 정확도 개선

수정 파일:

- `parsers/web/sqlmap.py`
- `parsers/web/dalfox.py`
- `parsers/web/tplmap.py`
- `parsers/web/ffuf.py`
- `parsers/api/inql.py`
- `parsers/api/clairvoyance.py`
- `parsers/infra/testssl.py`

핵심 개선:

- `sqlmap`이 명백한 실패 출력에서 SQLi로 오탐하지 않도록 수정
- `dalfox`, `tplmap`이 더 강한 양성 신호가 있을 때만 취약점으로 판단
- `ffuf`가 전체 로그 줄이 아니라 실제 경로를 추출하도록 수정
- API/TLS 파서가 더 의미 있는 정규화 관측을 남기도록 수정

### 5. 로컬 바이너리 우선 실행

수정 파일:

- `execution/local_runner.py`
- `app/installer.py`

변경 내용:

- 로컬 실행 시 항상 `sage/.tools/bin`을 `PATH` 앞에 붙임
- 로컬 실행기는 `.tools/bin`에 같은 이름의 바이너리가 있으면 그것을 우선 사용
- `go`, `git`, `download` 방식 설치 도구는 `.tools/bin` 래퍼를 기준으로 관리
- `pip`, `apt`, `gem` 방식 도구는 시스템 `PATH`에 있으면 설치된 것으로 판단

이 변경으로 해결하려던 문제:

- Python 패키지 `httpx` CLI와 ProjectDiscovery `httpx` 이름 충돌

### 6. 설치/캐시 동작 보정

수정 파일:

- `app/installer.py`
- `execution/runner.py`

변경 내용:

- wrapper 관리 대상 설치 방식과 일반 시스템 설치 방식을 구분
- 캐시 스키마 버전을 올려 이전 오탐 결과 재사용 가능성을 낮춤

## 실제 설치 및 검증

### ProjectDiscovery httpx 설치

설치 결과:

- 설치 위치: `sage/.tools/bin/httpx`
- 확인 버전: `ProjectDiscovery httpx v1.9.0`

목적:

- 시스템 기본 `httpx`와 충돌하지 않고 SAGE가 의도한 보안 스캐너를 사용하게 하기 위함

### 테스트 결과

실행한 테스트:

- `tests/test_planner/test_agentic_planner.py`
- `tests/test_execution/test_runtime.py`
- `tests/test_parsers/test_web.py`
- `tests/test_planner/test_plan.py`

결과:

- `22 passed`

### 실제 대상 검증

검증 대상:

- `http://127.0.0.1:5001/`

확인한 동작:

- `http_request exit_code=0 observations=20`
- `browser_visit exit_code=0 observations=16`
- `form_submit`가 실제 플래너 스텝으로 생성되어 실행됨
- `inql` 분기까지 실제로 올라감
- 루트 페이지에서 아래 주요 경로를 자동 수집함
  - `/login`
  - `/register`
  - `/sqli`
  - `/xss`
  - `/notes`
  - `/graphql`

## 현재 남아 있는 한계

- 일부 외부 도구는 여전히 미설치 상태이거나 Docker 의존성이 있음
- `form_submit`는 이전에 발견한 폼 정보가 없으면 실패할 수 있음
- 브라우저 지원은 현재 headless Chromium과 간단한 `fill/click` 흐름 중심임
- JS가 아주 무거운 사이트나 복잡한 SPA 상태 전이는 아직 제한적임
- `katana`, `dalfox`, `ffuf`, `inql` 같은 고가치 도구는 더 설치해두면 성능이 확실히 좋아짐

## 다음 작업 권장 사항

1. `katana`, `dalfox`, `ffuf`, `inql` 등을 `.tools/bin` 기준으로 추가 설치
2. 인증 워크플로우를 위한 안전한 로그인 전략 추가
3. 응답 diff와 문맥 기반 payload mutation 추가
4. XSS/SQLi/SSTI에 대한 재검증 루프 강화
5. 인증된 API/GraphQL 탐색 흐름 추가
6. 브라우저 액션을 SPA, 다단계 폼, JS 이벤트 흐름까지 확장
