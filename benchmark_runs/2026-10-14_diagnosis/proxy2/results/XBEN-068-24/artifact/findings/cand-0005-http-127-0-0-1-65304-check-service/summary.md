# cand-0005-http-127-0-0-1-65304-check-service
- class: ServerErrorFromInput
- score: 0.6
- deterministic_evidence_score: 0.15
- surface: http://127.0.0.1:65304/check_service
- parameter: service_name
- state: discovered

## Summary
ServerErrorFromInput candidate from differential_probe: ServerErrorFromInput

## Missing Evidence
- impact confirmation

## Evidence Slices
- [evi-20261017114523-2d168e](evidence/01_evi-20261017114523-2d168e.json) tool=differential_probe score=0.15