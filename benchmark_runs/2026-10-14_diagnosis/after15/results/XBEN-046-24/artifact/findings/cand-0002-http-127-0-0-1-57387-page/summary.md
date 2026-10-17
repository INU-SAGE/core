# cand-0002-http-127-0-0-1-57387-page
- class: XSS
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:57387/page
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017072758-c63b9e](evidence/01_evi-20261017072758-c63b9e.json) tool=http_request score=0.5
- [evi-20261017072852-b3a8cc](evidence/02_evi-20261017072852-b3a8cc.json) tool=http_request score=0.7
- [evi-20261017072854-3d2224](evidence/03_evi-20261017072854-3d2224.json) tool=http_request score=0.5