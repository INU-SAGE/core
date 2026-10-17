# cand-0015-http-127-0-0-1-60300-jobs
- class: SQLi
- score: 0.894
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:60300/jobs
- parameter: job_type
- state: discovered

## Summary
SQLi candidate from differential_probe: BooleanInjection

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017053816-8ed342](evidence/01_evi-20261017053816-8ed342.json) tool=differential_probe score=0.5