# cand-0013-http-127-0-0-1-63079-jobs
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.53
- surface: http://127.0.0.1:63079/jobs
- parameter: job_type
- state: discovered

## Summary
XSS candidate from http_request: private

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261014134305-275b88](evidence/01_evi-20261014134305-275b88.json) tool=http_request score=0.53