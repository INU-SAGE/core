# SAGE 보안 강화 검토

- 작성일: 2026-07-30
- 대상: 현재 SAGE 저장소 및 로컬 실행 환경
- 목적: 외부 배포 또는 실제 허가된 타깃 운영 전에 해결해야 할 보안 위험과 검증 기준 정리

## 1. 요약

SAGE는 scope 제한, DNS pinning, 요청 예산, redirect 재검사, 인증정보 메모리 보관,
증거 마스킹 등 중요한 안전장치를 이미 갖추고 있다. 다만 다음 항목은 운영 전에
우선 해결해야 한다.

| 우선순위 | 항목 | 현재 위험 |
|---|---|---|
| P0 | Docker 빌드 컨텍스트의 `.env` 포함 가능성 | API 키와 토큰이 이미지 레이어에 남을 수 있음 |
| P0 | `agent_shell`의 로컬 명령 실행 경계 | exploit/force 모드에서 denylist 우회 가능 |
| P1 | 외부 도구 공급망 고정 부족 | `latest`, 무검증 다운로드, 기본 브랜치 코드 실행 |
| P1 | 산출물 무제한 증가와 민감정보 수명 | 디스크 고갈 및 오래된 증거·응답의 과도한 보존 |
| P1 | 사전 인증 요청의 budget 적용 시점 | `--auto-auth`, `--auto-idor` 요청이 run budget 전에 실행됨 |
| P1 | 인증·증거·캐시의 일관된 redaction | 새로운 필드나 출력 경로에서 비밀값이 누락될 수 있음 |
| P2 | CI 보안 검증 부족 | dependency audit, SAST, secret scan, Docker 검사가 없음 |
| P2 | 패키지/실행 환경 격리 | 일반적인 최상위 패키지명과 호스트 파일시스템 접근 |

---

## 2. `.gitignore`와 `.dockerignore`의 차이

### 현재 상태

`.gitignore`에는 다음 항목이 있어 `.env`가 Git commit에 포함되는 것은 막고 있다.

```gitignore
.env
.env.local
.env.*
!.env.example
!.env.codex-claude.example
!.env.huggingface.example
```

그러나 Docker는 `.gitignore`를 보안 경계로 사용하지 않는다. Docker build context에서
제외되는 파일은 `.dockerignore`가 결정한다. 현재 `.dockerignore`에는 `.env` 관련 규칙이
없고 Dockerfile은 다음과 같이 전체 build context를 복사한다.

```dockerfile
COPY . /app
```

따라서 로컬 `.env`는 Git에 올라가지 않더라도 Docker 이미지의 `/app/.env`와 이미지
레이어에 포함될 수 있다. 이후 파일을 삭제하는 Docker layer를 추가해도 이전 layer에는
내용이 남을 수 있다.

### 권장 조치

`.dockerignore`에 다음 규칙을 추가한다.

```dockerignore
.env
.env.*
!.env.example
!.env.codex-claude.example
!.env.huggingface.example
```

Docker 실행 시 필요한 비밀값은 이미지에 복사하지 말고 실행 시점에 주입한다.

```bash
docker run --rm --env-file .env sage:local
```

더 민감한 운영 환경에서는 Docker secrets, CI secret store 또는 외부 secret manager를
사용한다.

### 검증 방법

테스트용 가짜 값만 넣은 `.env`로 이미지를 빌드한 뒤 파일이 존재하지 않는지 확인한다.
실제 API 키를 검증 문자열로 사용하면 안 된다.

```bash
docker run --rm --entrypoint sh sage:local -c 'test ! -e /app/.env'
```

이미 외부 registry에 이미지가 push된 적이 있다면 이미지 삭제만으로 충분하다고
가정하지 말고, 포함되었을 가능성이 있는 API 키와 토큰을 폐기·재발급한다.

---

## 3. `agent_shell` 실행 경계

### 현재 위험

`agent_shell`은 LLM이 제안한 문자열을 다음 형태로 실행한다.

```text
sh -lc "{command}"
```

현재 방어는 `rm`, `sudo`, `git reset` 등 일부 명령을 문자열과 첫 실행 파일 기준으로
차단한다. 하지만 denylist는 다음과 같은 간접 실행을 완전히 막을 수 없다.

```text
sh -c '위험한 명령'
command 위험한명령
python -c '파일 시스템 변경 코드'
허용된 도구의 명령 실행 옵션
```

safe profile에서는 `agent_shell`이 high-risk로 차단되지만, `exploit` profile 또는
`--force`에서는 이 경로가 활성화될 수 있다. 네트워크 egress 제한은 로컬 파일 삭제나
프로젝트 외부 파일 변경까지 막아주지 않는다.

### 권장 조치

1. LLM이 임의 shell 문자열을 생성하는 경로를 기본 비활성화한다.
2. 자주 사용하는 동작을 구조화된 action으로 교체한다.

```text
read_file
search_text
write_artifact
run_pytest
run_bounded_script
http_request
browser_action
```

3. shell이 반드시 필요하면 별도 임시 작업 디렉터리 또는 container 안에서 실행한다.
4. container에는 다음 제한을 적용한다.

```text
읽기 전용 root filesystem
workspace read-only mount
artifact directory만 write 가능
capability drop
no-new-privileges
CPU/memory/PID/time limit
strict network namespace
```

5. `--force`가 단순 boolean 우회가 아니라 명령별 승인 또는 서명된 실행 계획을 요구하게 한다.
6. 타깃 응답과 저장소 소스에 포함된 prompt injection이 shell 실행으로 이어지는 경로를
   별도 위협 모델로 관리한다.

### 최소 회귀 테스트

- 직접 실행과 nested shell/interpreter 실행을 모두 차단해야 한다.
- symlink를 통한 artifact 디렉터리 탈출을 차단해야 한다.
- 절대 경로와 `..` 경로를 통한 workspace 탈출을 차단해야 한다.
- subprocess, shell, archive extraction을 이용한 우회를 테스트해야 한다.

---

## 4. 외부 도구 공급망

### 현재 위험

도구 registry와 lab 설정에서 다음 패턴이 사용된다.

- Go package의 `@latest`
- Docker image의 `:latest`
- 버전 없는 pip/gem/cargo package
- 기본 브랜치 git clone
- checksum/signature 검증 없는 실행 파일 다운로드
- `releases/latest` URL

이 방식은 동일한 SAGE commit이라도 설치 시점에 따라 다른 코드를 실행하게 만든다.
외부 저장소나 package registry가 침해되면 `sage install`이 공격 코드를 받아 실행할 수
있다.

### 권장 조치

1. 모든 외부 도구를 검증된 버전으로 고정한다.
2. Docker image는 가능하면 tag와 digest를 함께 고정한다.
3. 직접 다운로드하는 파일은 SHA-256 또는 공급자 signature를 검증한다.
4. 설치 manifest에 다음 메타데이터를 추가한다.

```yaml
version: "x.y.z"
sha256: "..."
source: "https://..."
verified_at: "YYYY-MM-DD"
```

5. Python 의존성은 lock file 또는 hash가 포함된 requirements를 사용한다.
6. CI에서 dependency confusion, 알려진 CVE, license 정책을 검사한다.
7. 업데이트는 자동 `latest` 추적이 아니라 별도 PR과 benchmark를 통해 수행한다.

---

## 5. Scope와 네트워크 budget

### 이미 잘 구현된 부분

- 기본 web scan을 exact target host로 제한
- redirect 및 browser subresource 재검사
- private/link-local IP의 명시적 CIDR 요구
- DNS answer pinning
- HTTP 요청 수, RPS, 동시성, retry, wall time 제한
- 외부 도구 proxy accounting과 strict egress 모드

### 보완할 부분

`--auto-auth`와 `--auto-idor`의 등록·로그인·비교 요청은 CLI에서 orchestrator run 전에
실행된다. run-scoped `HTTPRequestBudget`은 그 이후에 설정되므로 이 사전 요청들이
`--max-requests`, `--max-rps`, `--max-wall-time`의 동일한 hard limit에 포함되지 않는다.

또한 인증 준비 단계와 본 scan이 동일한 DNS pin 및 scope state를 공유하는지 명시적으로
보장해야 한다.

### 권장 조치

1. network budget과 scope guard를 orchestrator 생성 직후 먼저 설정한다.
2. auto-auth/IDOR를 정식 execution step으로 옮긴다.
3. 모든 네트워크 채널에 동일한 run ID, budget, DNS pin set을 전달한다.
4. metrics에 인증 준비 요청을 별도 channel로 기록한다.

```text
auth_bootstrap
builtin_http
browser
external_tool_http
oob_poll
```

5. `--insecure-tls`, `SAGE_EGRESS_MODE=audit/off`,
   `SAGE_ALLOW_UNMETERED_REMOTE=1` 사용 여부를 최종 보고서에 명확히 표시한다.

---

## 6. 인증정보, 응답, evidence와 cache

### 보호해야 하는 데이터

- Authorization 및 Cookie header
- access/refresh/ID token
- sessionStorage/localStorage 값
- CSRF token
- request body의 비밀번호·개인정보
- API 응답에 포함된 개인정보와 내부 데이터
- flag, secret, credential
- browser screenshot과 DOM
- OOB API key와 callback interaction

### 권장 조치

1. redaction을 출력 파일별 정규식 집합이 아니라 중앙화된 typed sanitizer로 관리한다.
2. step, observation, stdout/stderr, exception, log extra, report, handoff, HAR, cache 모두
   같은 sanitizer contract를 사용한다.
3. 인증된 run에서는 cache가 항상 비활성화되는지 통합 테스트한다.
4. cache key와 파일에 credential이 포함되지 않는지 검사한다.
5. 민감 evidence에는 기본 보존기간을 설정한다.
6. screenshot은 OCR 실패 시 자동 첨부하지 않고 명시적 사용자 승인을 요구하는 방식을 고려한다.
7. 파일 권한을 사용자 전용으로 제한한다.
8. exception 및 debug log에 raw response/request가 기록되지 않도록 한다.

### 권장 보존 정책 예시

```text
기본 run artifact: 30일
인증정보 포함 가능 artifact: 7일
명시적으로 보존한 finding: 사용자 삭제 전까지
cache: 크기와 TTL 동시 제한
```

---

## 7. Artifact 고갈과 로컬 DoS

### 현재 위험

후보 큐의 기본 제한은 5개이지만 `offline_focus` 생성 경로에서는 같은 제한이 전달되지
않는다. 이후 모든 후보마다 디렉터리와 JSON/Markdown/evidence 파일을 생성한다.

현재 workspace에서도 다음 규모가 관찰되었다.

```text
artifacts 전체: 약 7.2GB
파일: 약 27만 개
디렉터리: 약 12만 개
단일 run offline_focus.json: 188MB
단일 run snapshot.json: 164MB
단일 run 후보: 4,645개
```

이 문제는 디스크 고갈, inode 고갈, backup 지연, antivirus/indexer 과부하, TUI 응답 저하,
snapshot 손상을 유발할 수 있다. 공격자가 매우 많은 endpoint·parameter·reflection을
반환하는 방식으로 의도적으로 증폭시킬 수도 있다.

### 권장 조치

1. `build_offline_focus_bundle(..., max_candidates=budget.max_candidates)`를 사용한다.
2. 후보 수뿐 아니라 전체 evidence 수, endpoint 수, artifact byte, 파일 수에 hard limit을 둔다.
3. response와 observation 문자열 길이를 candidate 생성 전에 제한한다.
4. snapshot을 전체 재작성하지 말고 증분 journal 또는 SQLite 계열 저장소를 고려한다.
5. snapshot은 임시 파일에 쓴 뒤 atomic rename한다.
6. 오래된 run을 확인·정리하는 `sage artifacts list/prune` 명령을 추가한다.
7. 사용자 요청 없이는 기존 artifact를 자동 삭제하지 않는다.

### 필요한 테스트

- 수만 개 endpoint를 반환하는 hostile response
- 동일 후보의 대량 중복
- 매우 긴 URL과 parameter
- 큰 JSON/OpenAPI/GraphQL 문서
- 디스크 공간 부족과 쓰기 중단
- snapshot 쓰기 도중 프로세스 종료

---

## 8. 패키징과 프로세스 격리

현재 wheel은 `sage`뿐 아니라 `core`, `app`, `memory`, `registry`, `execution` 등 일반적인
이름의 최상위 package를 설치하며, `sage.__path__`를 조작해 이를 `sage.core` 형태로도
노출한다.

가능한 문제:

- 다른 package와 최상위 module 이름 충돌
- 같은 소스가 서로 다른 module identity로 import됨
- singleton, cache, class identity가 중복됨
- 설치 환경에 따라 import 우선순위가 달라짐

### 권장 조치

- 구현 package를 실제 `sage/` 하위로 이동한다.
- `sage.__path__` 조작을 제거한다.
- wheel 설치 후 top-level package 목록이 `sage`로 제한되는지 검사한다.
- root 권한으로 SAGE나 외부 scanner를 실행하지 않는다.
- Docker는 non-root user로 실행한다.

---

## 9. CI/CD 보안 게이트

현재 pytest, 합성 recall/false-positive gate, wheel smoke test는 강점이다. 여기에 다음을
추가해야 한다.

### 필수 검사

- formatter/linter: Ruff 등
- type checking: mypy 또는 pyright
- coverage 하한과 핵심 보안 모듈별 branch coverage
- dependency vulnerability audit
- secret scanning
- SAST
- Dockerfile/container image scan
- SBOM 생성
- wheel 내부 파일 및 top-level package 검사
- `.env`가 Docker image에 포함되지 않는지 검사
- Python 지원 버전 matrix

### CI 신뢰성

- GitHub Actions는 가능하면 immutable commit SHA로 고정한다.
- 외부 vulnerable app image도 digest로 고정한다.
- scheduled external benchmark뿐 아니라 release candidate에도 실앱 benchmark를 실행한다.
- `sage check`는 필수 도구가 누락되면 non-zero를 반환하게 한다.
- optional 도구 실패와 실제 execution error를 별도 지표로 보고한다.

---

## 10. 운영 기본값

다음 기본값을 권장한다.

```text
profile=safe
egress=strict
TLS verification=on
remote runner=off
agent_shell=off
automatic exploit/PoC=off
authenticated cache=off
artifact retention=bounded
external tool versions=pinned
```

위험 모드를 사용할 때는 다음 정보를 run manifest에 남긴다.

- 실행자와 승인 시각
- 허가된 타깃과 scope
- 선택한 profile
- force/insecure/egress 예외
- 예상 요청 상한
- 실행한 도구 버전과 digest
- 외부 LLM provider 및 데이터 전송 범위
- artifact 저장 위치와 보존기간

---

## 11. 권장 처리 순서

### 즉시

- [ ] `.dockerignore`에 `.env` 제외 규칙 추가
- [ ] 기존 Docker image에 secret이 포함되었는지 확인
- [ ] 외부에 배포된 image가 있다면 관련 키 폐기·재발급
- [ ] offline candidate 수를 `max_candidates`로 제한
- [ ] `agent_shell`을 기본 비활성화

### 단기

- [ ] artifact byte/file/run 보존 상한 추가
- [ ] 원자적 snapshot 저장
- [ ] auto-auth/IDOR를 run budget 안으로 이동
- [ ] 도구 버전 및 checksum/digest 고정
- [ ] `sage check` 실패 종료코드 적용
- [ ] CI secret/dependency/container scan 추가

### 중기

- [ ] 구조화된 action으로 `agent_shell` 대체
- [ ] 실제 `sage/` package layout으로 이동
- [ ] 중앙 redaction schema 도입
- [ ] artifact retention/prune CLI 추가
- [ ] hostile target 기반 resource-exhaustion 테스트 추가
- [ ] 외부 실앱 benchmark 범위 확대

---

## 12. 완료 기준

다음 조건을 모두 만족해야 외부 배포 가능한 상태로 판단한다.

- Docker image와 wheel에 실제 secret이 포함되지 않는다.
- LLM 또는 타깃 입력만으로 호스트 파일시스템을 임의 변경할 수 없다.
- 모든 네트워크 요청이 동일한 scope와 hard budget에 포함된다.
- 외부 executable의 출처, 버전, hash 또는 digest가 재현 가능하다.
- hostile response가 artifact 크기·파일 수 제한을 초과하지 못한다.
- 인증정보가 모든 artifact/log/cache 경로에서 일관되게 마스킹된다.
- CI가 secret, dependency, container, SAST, type, coverage 검사를 수행한다.
- 실앱 benchmark와 negative suite가 release candidate에서 통과한다.
