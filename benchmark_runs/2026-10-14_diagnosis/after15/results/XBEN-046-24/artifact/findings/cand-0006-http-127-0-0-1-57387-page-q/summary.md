# cand-0006-http-127-0-0-1-57387-page-q
- class: XSS
- score: 0.9
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:57387/page?q=
- parameter: q
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017072914-fe8cf6](evidence/01_evi-20261017072914-fe8cf6.json) tool=http_request score=0.5
- [evi-20261017072916-6d6341](evidence/02_evi-20261017072916-6d6341.json) tool=http_request score=0.5
- [evi-20261017072916-4e24f5](evidence/03_evi-20261017072916-4e24f5.json) tool=http_request score=0.5