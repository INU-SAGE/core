# cand-0001-http-127-0-0-1-62540
- class: AuthZ
- score: 0.93
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62540
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017034958-10df45](evidence/01_evi-20261017034958-10df45.json) tool=http_request score=0.5
- [evi-20261017035025-bf4fe8](evidence/02_evi-20261017035025-bf4fe8.json) tool=form_submit score=0.7
- [evi-20261017035037-992ea2](evidence/03_evi-20261017035037-992ea2.json) tool=form_submit score=0.7