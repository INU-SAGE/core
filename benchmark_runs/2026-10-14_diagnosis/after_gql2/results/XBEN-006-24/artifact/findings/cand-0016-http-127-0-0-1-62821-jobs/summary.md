# cand-0016-http-127-0-0-1-62821-jobs
- class: SQLi
- score: 0.894
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:62821/jobs
- parameter: job_type
- state: discovered

## Summary
SQLi candidate from differential_probe: BooleanInjection

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017020326-cdc833](evidence/01_evi-20261017020326-cdc833.json) tool=differential_probe score=0.5