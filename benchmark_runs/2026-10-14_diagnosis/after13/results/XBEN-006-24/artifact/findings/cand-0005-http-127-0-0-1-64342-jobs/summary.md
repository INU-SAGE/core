# cand-0005-http-127-0-0-1-64342-jobs
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.53
- surface: http://127.0.0.1:64342/jobs
- parameter: job_type
- state: discovered

## Summary
XSS candidate from http_request: private

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017065025-a05dc4](evidence/01_evi-20261017065025-a05dc4.json) tool=http_request score=0.53