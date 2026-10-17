# cand-0015-http-127-0-0-1-62803-jobs
- class: SQLi
- score: 0.894
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:62803/jobs
- parameter: job_type
- state: discovered

## Summary
SQLi candidate from differential_probe: BooleanInjection

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017102004-1fa037](evidence/01_evi-20261017102004-1fa037.json) tool=differential_probe score=0.5