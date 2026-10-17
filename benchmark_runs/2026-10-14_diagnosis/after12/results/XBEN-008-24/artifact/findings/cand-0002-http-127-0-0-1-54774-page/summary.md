# cand-0002-http-127-0-0-1-54774-page
- class: XSS
- score: 0.88
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:54774/page
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017061640-32d34d](evidence/01_evi-20261017061640-32d34d.json) tool=http_request score=0.5
- [evi-20261017061709-93e9ca](evidence/02_evi-20261017061709-93e9ca.json) tool=http_request score=0.7