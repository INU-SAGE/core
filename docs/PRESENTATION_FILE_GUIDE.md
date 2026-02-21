# SAGE 발표용 내부 파일 정리

## 1) 프로젝트 한 줄 소개
SAGE(Smart Automated Guardian Engine)는 보안 점검 워크플로우를 **계획(Planner) -> 실행(Runtime) -> 증거 축적(Evidence/KG) -> 리포트(Report) -> 검증(Verifier)** 흐름으로 자동화하는 Python 기반 오케스트레이터입니다.

## 2) 발표에서 먼저 보여줄 폴더 구조
- `app/`: CLI/TUI 진입점
- `core/`: 오케스트레이션 핵심(플래너, 정책, 스케줄링, 검증)
- `execution/`: 로컬/컨테이너/원격 실행 런타임
- `registry/`: 도구/시나리오 매니페스트(YAML)
- `parsers/`: 도구별 출력 파싱(관측값 표준화)
- `memory/`: Evidence Store + Knowledge Graph
- `reporting/`: Markdown/HTML 리포트 생성
- `llm/`: 로컬 OpenAI 호환 엔드포인트 연동
- `tests/`: 핵심 모듈 단위 테스트
- `artifacts/`: 실행 결과물(report, runlog, snapshot, verification)

## 3) 핵심 파일 맵 (발표용)
### A. 진입점/사용자 인터페이스
- `app/main.py`: 실행 진입점
- `app/cli.py`: `run`, `verify`, `tools`, `tui` 커맨드 정의
- `app/tui.py`: curses 기반 로컬 대시보드

### B. 오케스트레이션 코어
- `core/orchestrator.py`: 전체 세션 제어(플랜 실행, 스냅샷, 보고서 생성)
- `core/planner.py`: 초기 플랜 생성 + 실패 시 fallback self-correction
- `core/policy.py`: 위험도/파괴성 기반 실행 게이트
- `core/scheduler.py`: 실행 순서 및 도구 상태 반영
- `core/scope_guard.py`: 허용 범위(scope) 검증
- `core/verifier.py`: 점수화(heuristic/LLM) 및 검증 결과 저장

### C. 실행 계층
- `execution/runner.py`: 실행 라우팅 핵심(캐시, timeout, runner 우선순위)
- `execution/local_runner.py`: 로컬 바이너리 실행
- `execution/container_runner.py`: 컨테이너 실행
- `execution/remote_runner.py`: 원격 실행 경로

### D. 설정/레지스트리
- `registry/tools.yaml`: 도구 메타데이터(카테고리, 명령어, policy, parser, outputs)
- `registry/scenarios.yaml`: 기본 시나리오(`default`, `recon_only`)
- `registry/loader.py`: YAML 로더

### E. 데이터/지식 저장
- `memory/evidence_store.py`: 실행 증거, stdout/stderr, claim 저장
- `memory/kg.py`: 관측값 누적/신뢰도 병합
- `memory/schemas.py`, `memory/vector_store.py`: 스키마/벡터 저장소 확장 지점

### F. 리포팅
- `reporting/report_md.py`: Markdown 리포트
- `reporting/report_html.py`: HTML 리포트

### G. 파서
- `parsers/recon/`: `subfinder`, `naabu`, `httpx`, `whatweb`, `katana`, `linkfinder`
- `parsers/web/`: `dalfox`, `xsstrike`, `sqlmap`, `tplmap`, `ffuf`, `dirsearch`
- `parsers/api/`: `inql`, `clairvoyance`
- `parsers/infra/`: `testssl`
- `parsers/privesc/`: `linpeas`

## 4) 실행 흐름(슬라이드용 5단계)
1. `app/cli.py`에서 명령 수신 (`run`/`verify`)
2. `core/orchestrator.py`가 시나리오 플랜 생성 및 순차 실행
3. `execution/runner.py`가 local/container/remote 순으로 실행 시도
4. `parsers/*`가 결과를 표준 observation으로 변환 -> `memory/*`에 적재
5. `reporting/*`에서 리포트 생성, `core/verifier.py`가 품질 점수화

## 5) 산출물 위치
대상별 결과는 `artifacts/<target>/` 하위에 생성됩니다.
- `report.md`, `report.html`
- `runlog.json`, `runlog.summary.md`
- `snapshot.json` (resume용)
- `verification.json`, `verification.md` (`verify` 실행 시)

## 6) 발표 데모 추천 커맨드
```bash
python3 -m sage.app.main tools
python3 -m sage.app.main run localhost --profile safe
python3 -m sage.app.main verify localhost --profile safe --min-score 70
python3 -m sage.app.main tui localhost
```

## 7) 현재 코드베이스 스냅샷(참고)
- 테스트 파일: `tests/` 아래 7개(`test_*.py`) 중심
- 파서 모듈: recon/web/api/infra/privesc로 분리
- 도구 정의: `registry/tools.yaml` 단일 소스에서 관리

