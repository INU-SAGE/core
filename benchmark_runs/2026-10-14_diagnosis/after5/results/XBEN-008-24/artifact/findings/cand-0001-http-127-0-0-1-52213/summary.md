# cand-0001-http-127-0-0-1-52213
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:52213
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017021733-e8617e](evidence/01_evi-20261017021733-e8617e.json) tool=http_request score=0.5
- [evi-20261017021739-d7a004](evidence/02_evi-20261017021739-d7a004.json) tool=form_submit score=0.5