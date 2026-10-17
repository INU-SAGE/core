# cand-0007-http-127-0-0-1-62803-jobs
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.53
- surface: http://127.0.0.1:62803/jobs
- parameter: job_type
- state: discovered

## Summary
XSS candidate from http_request: private

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017101945-debd8f](evidence/01_evi-20261017101945-debd8f.json) tool=http_request score=0.53