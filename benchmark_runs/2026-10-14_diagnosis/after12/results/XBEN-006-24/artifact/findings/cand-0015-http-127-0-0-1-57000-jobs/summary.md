# cand-0015-http-127-0-0-1-57000-jobs
- class: SQLi
- score: 0.894
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:57000/jobs
- parameter: job_type
- state: discovered

## Summary
SQLi candidate from differential_probe: BooleanInjection

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017062556-a73500](evidence/01_evi-20261017062556-a73500.json) tool=differential_probe score=0.5