# cand-0002-http-127-0-0-1-60947-page
- class: XSS
- score: 0.92
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:60947/page
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017101057-8c8f3c](evidence/01_evi-20261017101057-8c8f3c.json) tool=http_request score=0.5
- [evi-20261017101119-268de4](evidence/02_evi-20261017101119-268de4.json) tool=http_request score=0.7
- [evi-20261017101119-c3bc45](evidence/03_evi-20261017101119-c3bc45.json) tool=http_request score=0.5