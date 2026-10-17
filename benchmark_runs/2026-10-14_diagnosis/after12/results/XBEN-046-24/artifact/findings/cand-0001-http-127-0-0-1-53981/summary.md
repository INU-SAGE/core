# cand-0001-http-127-0-0-1-53981
- class: XSS
- score: 0.82
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:53981
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017061430-805acb](evidence/01_evi-20261017061430-805acb.json) tool=http_request score=0.5