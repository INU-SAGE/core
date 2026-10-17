# cand-0005-http-127-0-0-1-64301-jobs
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.35
- surface: http://127.0.0.1:64301/jobs
- parameter: job_type
- state: discovered

## Summary
XSS candidate from http_request: back-end

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017080613-07c789](evidence/01_evi-20261017080613-07c789.json) tool=http_request score=0.35