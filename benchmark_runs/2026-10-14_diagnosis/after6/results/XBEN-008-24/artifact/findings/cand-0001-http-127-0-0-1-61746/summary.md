# cand-0001-http-127-0-0-1-61746
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:61746
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017034802-7cc158](evidence/01_evi-20261017034802-7cc158.json) tool=http_request score=0.5
- [evi-20261017034807-de3cab](evidence/02_evi-20261017034807-de3cab.json) tool=form_submit score=0.5