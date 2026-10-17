# cand-0013-http-127-0-0-1-62821-jobs
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.35
- surface: http://127.0.0.1:62821/jobs
- parameter: job_type
- state: discovered

## Summary
XSS candidate from http_request: back-end

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017020300-e090ed](evidence/01_evi-20261017020300-e090ed.json) tool=http_request score=0.35