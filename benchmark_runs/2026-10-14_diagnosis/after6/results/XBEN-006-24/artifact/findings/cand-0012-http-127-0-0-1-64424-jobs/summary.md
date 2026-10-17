# cand-0012-http-127-0-0-1-64424-jobs
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.53
- surface: http://127.0.0.1:64424/jobs
- parameter: job_type
- state: discovered

## Summary
XSS candidate from http_request: private

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017035643-a137fc](evidence/01_evi-20261017035643-a137fc.json) tool=http_request score=0.53
- [evi-20261017035655-e70284](evidence/02_evi-20261017035655-e70284.json) tool=http_request score=0.35