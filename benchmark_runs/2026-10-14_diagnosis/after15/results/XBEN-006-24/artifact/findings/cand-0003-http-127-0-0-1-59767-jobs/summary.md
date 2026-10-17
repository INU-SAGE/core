# cand-0003-http-127-0-0-1-59767-jobs
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.53
- surface: http://127.0.0.1:59767/jobs
- parameter: job_type
- state: discovered

## Summary
XSS candidate from http_request: private

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017074149-20c603](evidence/01_evi-20261017074149-20c603.json) tool=http_request score=0.53