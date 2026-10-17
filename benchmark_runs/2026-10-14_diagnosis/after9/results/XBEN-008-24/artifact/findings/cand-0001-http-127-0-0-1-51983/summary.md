# cand-0001-http-127-0-0-1-51983
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:51983
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017050458-af560d](evidence/01_evi-20261017050458-af560d.json) tool=http_request score=0.5
- [evi-20261017050517-16195e](evidence/02_evi-20261017050517-16195e.json) tool=form_submit score=0.5