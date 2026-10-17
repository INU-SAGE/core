# cand-0004-http-127-0-0-1-65304-check-service
- class: ArgumentInjection
- score: 0.88
- deterministic_evidence_score: 0.15
- surface: http://127.0.0.1:65304/check_service
- parameter: service_name
- state: discovered

## Summary
ArgumentInjection candidate from command_injection_probe: ArgumentInjection

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017114516-530cbf](evidence/01_evi-20261017114516-530cbf.json) tool=command_injection_probe score=0.15