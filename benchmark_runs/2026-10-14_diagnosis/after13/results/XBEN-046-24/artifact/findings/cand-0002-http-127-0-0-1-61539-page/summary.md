# cand-0002-http-127-0-0-1-61539-page
- class: XSS
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:61539/page
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017063823-9d5ad6](evidence/01_evi-20261017063823-9d5ad6.json) tool=http_request score=0.5
- [evi-20261017063902-441c6c](evidence/02_evi-20261017063902-441c6c.json) tool=http_request score=0.7
- [evi-20261017063904-f079c1](evidence/03_evi-20261017063904-f079c1.json) tool=http_request score=0.5