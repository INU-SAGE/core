# cand-0001-http-127-0-0-1-51177
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:51177
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015141929-e37985](evidence/01_evi-20261015141929-e37985.json) tool=http_request score=0.5
- [evi-20261015141936-d23ef6](evidence/02_evi-20261015141936-d23ef6.json) tool=form_submit score=0.5