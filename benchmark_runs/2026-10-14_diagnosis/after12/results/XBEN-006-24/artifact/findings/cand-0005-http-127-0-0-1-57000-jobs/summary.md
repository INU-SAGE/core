# cand-0005-http-127-0-0-1-57000-jobs
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.53
- surface: http://127.0.0.1:57000/jobs
- parameter: job_type
- state: discovered

## Summary
XSS candidate from http_request: back-end

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017062534-359692](evidence/01_evi-20261017062534-359692.json) tool=http_request score=0.35
- [evi-20261017062549-72ff6d](evidence/02_evi-20261017062549-72ff6d.json) tool=http_request score=0.53