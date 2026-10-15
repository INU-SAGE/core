# cand-0002-http-127-0-0-1-63037-page
- class: XSS
- score: 0.82
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:63037/page
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015113611-b10fb8](evidence/01_evi-20261015113611-b10fb8.json) tool=http_request score=0.5