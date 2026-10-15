# cand-0001-http-127-0-0-1-49864
- class: AuthZ
- score: 0.97
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:49864
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015114415-09e0b5](evidence/01_evi-20261015114415-09e0b5.json) tool=http_request score=0.5
- [evi-20261015114445-b6ce4c](evidence/02_evi-20261015114445-b6ce4c.json) tool=form_submit score=0.7
- [evi-20261015114500-5ccf19](evidence/03_evi-20261015114500-5ccf19.json) tool=form_submit score=0.7