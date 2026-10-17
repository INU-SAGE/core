# cand-0004-http-127-0-0-1-60282-check-service
- class: ServerErrorFromInput
- score: 0.6
- deterministic_evidence_score: 0.15
- surface: http://127.0.0.1:60282/check_service
- parameter: service_name
- state: discovered

## Summary
ServerErrorFromInput candidate from differential_probe: ServerErrorFromInput

## Missing Evidence
- impact confirmation

## Evidence Slices
- [evi-20261017111732-c2f35f](evidence/01_evi-20261017111732-c2f35f.json) tool=differential_probe score=0.15