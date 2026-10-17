# cand-0001-http-127-0-0-1-64456
- class: AuthZ
- score: 0.97
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:64456
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017055402-d5a56e](evidence/01_evi-20261017055402-d5a56e.json) tool=http_request score=0.5
- [evi-20261017055420-5c4ef1](evidence/02_evi-20261017055420-5c4ef1.json) tool=form_submit score=0.7
- [evi-20261017055435-04dc65](evidence/03_evi-20261017055435-04dc65.json) tool=form_submit score=0.7