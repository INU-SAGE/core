# SAGE 진단용 툴 매핑 구현 요약 (2026-02-16)

## 1) 이번 작업 목표
- 공격 자동화가 아닌 **진단 목적의 비파괴 스캔 오케스트레이션** 연결
- 기존 스캐폴드(더미 실행기)에서 실제 로컬 툴 실행/파싱 가능 상태로 확장

## 2) 주요 변경 사항

### 실행 파이프라인
- `execution/local_runner.py`
  - 실제 커맨드 실행(`subprocess.run`)
  - `{target}` 및 파라미터 템플릿 치환
  - timeout/명령어 미설치(`exit_code=127`) 처리
  - 파서 동적 로딩 및 결과 통합(`observations`, `stdout`, `stderr`, `exit_code`)

- `execution/runner.py`
  - `tools.yaml`의 기본 timeout(`settings.execution.default_timeout_sec`)을 step 실행에 반영

### 정책/오케스트레이션
- `core/orchestrator.py`
  - 툴 메타의 `policy.destructive`를 게이트 체크에 반영
  - 단계별 실행 결과 로그 추가  
    (`step_done tool=<name> exit_code=<code> observations=<count>`)

### 플래너
- `core/planner.py`
  - 기본 플랜 확장:
    - `naabu`, `httpx`, `whatweb`, `katana`, `ffuf`, `dalfox`, `tplmap`, `testssl`
    - 도메인 대상일 때 `subfinder` 추가
  - 로컬 타깃(`localhost/127.0.0.1`)이면 `subfinder` 제외

## 3) 툴 매핑 확장 (`registry/tools.yaml`)

### 기존 + 유지
- `subfinder`, `naabu`, `httpx`, `dalfox`, `tplmap`, `testssl`, `linpeas`

### 신규 추가
- Web/API/Recon 중심 진단용:
  - `xsstrike`
  - `sqlmap` (저위험 진단 옵션: `--level 1 --risk 1 --smart --threads 1 --batch`)
  - `ffuf`
  - `dirsearch`
  - `katana`
  - `whatweb`
  - `linkfinder`
  - `inql`
  - `clairvoyance`

### 카테고리 추가
- `api` 카테고리 신설 (GraphQL/API 진단용)

## 4) 파서 추가/보완

### 신규 파서 파일
- `parsers/recon/whatweb.py`
- `parsers/recon/katana.py`
- `parsers/recon/linkfinder.py`
- `parsers/web/xsstrike.py`
- `parsers/web/sqlmap.py`
- `parsers/web/ffuf.py`
- `parsers/web/dirsearch.py`
- `parsers/api/inql.py`
- `parsers/api/clairvoyance.py`
- `parsers/api/__init__.py`

### 보완
- `parsers/web/ffuf.py`
  - `ffuf` 결과 중 상태코드 라인만 관측치로 채택하도록 필터링

## 5) 실행 검증 결과

### 실행 명령
```bash
python3 -m sage.app.main run localhost:5002 --profile safe
```

### 확인된 동작
- 오케스트레이터는 정상 종료
- 단계별 `tool/exit_code/observations` 로그 출력
- 미설치 툴은 실패로 중단되지 않고 안전하게 스킵 처리

## 6) 현재 로컬 툴 설치 상태 (점검 시점)

### 설치됨
- `httpx`
- `sqlmap`
- `ffuf`
- `whatweb`

### 미설치
- `subfinder`, `naabu`, `dalfox`, `xsstrike`, `tplmap`, `dirsearch`
- `katana`, `linkfinder`, `inql`, `clairvoyance`, `testssl.sh`, `linpeas.sh`

## 7) 테스트/검증 메모
- `pytest`/`python3 -m pytest`는 환경에 없어 실행 불가
- 대신 문법 검증은 통과:
```bash
python3 -m compileall -q .
```

## 8) 보안 범위(이번 구현 기준)
- 지원: 진단/탐지 중심의 비파괴 스캔 오케스트레이션
- 비지원: 권한상승 자동화, reverse shell, 백도어/지속성 구축 등 공격 자동화
