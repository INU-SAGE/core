# cand-0001-http-127-0-0-1-65430
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:65430
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015114209-e3731f](evidence/01_evi-20261015114209-e3731f.json) tool=http_request score=0.5
- [evi-20261015114215-d2fc8c](evidence/02_evi-20261015114215-d2fc8c.json) tool=form_submit score=0.5