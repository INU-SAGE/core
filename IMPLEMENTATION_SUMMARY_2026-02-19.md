# SAGE 구현 체크 요약 (2026-02-19)

## 1) 목표
- 실사용 가능도 약 70% 수준을 목표로 실행 안정성/증거 추적/리포팅 흐름 강화

## 2) 이번 반영 핵심
- 실행 우선순위 `Local -> Container -> Remote` 폴백 로직 구현
- `ContainerRunner` 실제 `docker run --rm` 실행 연결
- `RemoteRunner` 기본 SSH 실행 경로 구현(`SAGE_REMOTE_HOST` 기반)
- Evidence Ledger 강화: `evidence_id`, `timestamp`, `runner`, `exit_code`, `attempts` 저장
- Adaptive Planner 자기수정: 실패 도구에 대한 대체 스텝 자동 추가
- 리포트 산출물 저장: `artifacts/<target>/report.md`, `report.html`
- 테스트 보강: 실행 폴백/자기수정/증거 저장 케이스 추가

## 3) 현재 완성도 판단
- 약 70% (기능 골격 + 실행 신뢰성 + 추적성 확보)

### 완료
- CLI/오케스트레이션 기본 루프
- 다수 도구 매핑 및 기본 파서
- 로컬/컨테이너/원격 실행 인터페이스
- 증거 기록과 리포트 출력

### 미완
- 고급 정책 엔진(승인/리스크 기반)
- 고품질 파서 정규화(JSON 우선, 스키마 검증)
- TUI 구현
- e2e 테스트와 CI 자동화

## 4) 실행 메모
- 패키지 실행 시 프로젝트 상위 디렉터리에서:
  - `cd .. && python3 -m sage.app.main run localhost --profile safe`
- 도구 미설치 시에도 오케스트레이터는 중단 없이 진행하며 증거/실패 코드 기록
