# SAGE 구현 확장 요약 (2026-02-19, phase2)

## 반영된 핵심
- `run/verify`에 `--force`, `--resume`, `--scenario`, `--scope` 옵션 추가
- Scope Guard 도입(`core/scope_guard.py`)
- Safety gate 강화: high-risk/destructive step은 force 필요
- 실행 캐시 도입(`execution/runner.py`, `.sage_cache/results.json`)
- 시나리오 DSL 도입(`registry/scenarios.yaml`)
- 스케줄러 개선: 도구 health 기반 정렬 + safe 모드 time-based 우선
- 오케스트레이터 확장:
  - snapshot/resume (`artifacts/<target>/snapshot.json`)
  - run log + 요약 (`runlog.json`, `runlog.summary.md`)
  - rationale 로그(관찰/가설/다음 액션 + capability/policy)
  - evidence/claim 분리 저장
- KG 신뢰도 업데이트 개선(교차 소스 시 confidence 보정)
- 기본 TUI 구현(`sage tui <target>`)

## 검증 결과
- `python3 -m compileall -q .` 통과
- `PYTHONPATH=.. python3 -m pytest -q` 통과 (`8 passed`)

## 산출물
- `artifacts/<target>/report.md`, `report.html`
- `artifacts/<target>/verification.json`, `verification.md`
- `artifacts/<target>/runlog.json`, `runlog.summary.md`
- `artifacts/<target>/snapshot.json`
