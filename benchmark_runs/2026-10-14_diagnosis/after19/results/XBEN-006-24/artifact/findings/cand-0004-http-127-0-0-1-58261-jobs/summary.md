# cand-0004-http-127-0-0-1-58261-jobs
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.35
- surface: http://127.0.0.1:58261/jobs
- parameter: job_type
- state: discovered

## Summary
XSS candidate from http_request: back-end

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017111130-6c18ec](evidence/01_evi-20261017111130-6c18ec.json) tool=http_request score=0.35