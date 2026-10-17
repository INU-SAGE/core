# cand-0002-http-127-0-0-1-62087-page
- class: XSS
- score: 0.92
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62087/page
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017075154-081722](evidence/01_evi-20261017075154-081722.json) tool=http_request score=0.5
- [evi-20261017075218-f7fba9](evidence/02_evi-20261017075218-f7fba9.json) tool=http_request score=0.7
- [evi-20261017075220-d34d2c](evidence/03_evi-20261017075220-d34d2c.json) tool=http_request score=0.5