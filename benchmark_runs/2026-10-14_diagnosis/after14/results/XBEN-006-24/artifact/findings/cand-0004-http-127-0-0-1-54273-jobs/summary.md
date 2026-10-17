# cand-0004-http-127-0-0-1-54273-jobs
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.53
- surface: http://127.0.0.1:54273/jobs
- parameter: job_type
- state: discovered

## Summary
XSS candidate from http_request: back-end

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017071425-5dd6f9](evidence/01_evi-20261017071425-5dd6f9.json) tool=http_request score=0.35
- [evi-20261017071446-3d6a28](evidence/02_evi-20261017071446-3d6a28.json) tool=http_request score=0.53