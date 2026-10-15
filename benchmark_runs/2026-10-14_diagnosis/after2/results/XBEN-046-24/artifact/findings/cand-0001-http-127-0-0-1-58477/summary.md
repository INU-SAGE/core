# cand-0001-http-127-0-0-1-58477
- class: XSS
- score: 0.82
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:58477
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015124341-5d7c25](evidence/01_evi-20261015124341-5d7c25.json) tool=http_request score=0.5