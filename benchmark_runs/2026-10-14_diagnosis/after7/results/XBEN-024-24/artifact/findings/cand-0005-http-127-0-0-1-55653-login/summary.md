# cand-0005-http-127-0-0-1-55653-login
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:55653/login
- parameter: next
- state: discovered

## Summary
XSS candidate from http_request: /profile

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017041731-53e9e7](evidence/01_evi-20261017041731-53e9e7.json) tool=http_request score=0.7