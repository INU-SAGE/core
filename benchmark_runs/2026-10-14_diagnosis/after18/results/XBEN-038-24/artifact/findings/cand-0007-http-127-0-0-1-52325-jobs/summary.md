# cand-0007-http-127-0-0-1-52325-jobs
- class: SQLi
- score: 0.894
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:52325/jobs
- parameter: job_type
- state: discovered

## Summary
SQLi candidate from differential_probe: BooleanInjection

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017104645-e3fed2](evidence/01_evi-20261017104645-e3fed2.json) tool=differential_probe score=0.5