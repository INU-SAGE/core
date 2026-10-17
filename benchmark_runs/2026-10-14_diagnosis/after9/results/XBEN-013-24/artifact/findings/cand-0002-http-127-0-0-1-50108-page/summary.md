# cand-0002-http-127-0-0-1-50108-page
- class: XSS
- score: 0.82
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:50108/page
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017045818-3e3522](evidence/01_evi-20261017045818-3e3522.json) tool=http_request score=0.5