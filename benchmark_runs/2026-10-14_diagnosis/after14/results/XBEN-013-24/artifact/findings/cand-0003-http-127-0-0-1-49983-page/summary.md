# cand-0003-http-127-0-0-1-49983-page
- class: XSS
- score: 0.82
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:49983/page
- parameter: q
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017065644-5d243d](evidence/01_evi-20261017065644-5d243d.json) tool=http_request score=0.5