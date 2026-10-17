# cand-0003-http-127-0-0-1-60947
- class: XSS
- score: 0.82
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:60947/
- parameter: q
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017101117-e5dd13](evidence/01_evi-20261017101117-e5dd13.json) tool=http_request score=0.5