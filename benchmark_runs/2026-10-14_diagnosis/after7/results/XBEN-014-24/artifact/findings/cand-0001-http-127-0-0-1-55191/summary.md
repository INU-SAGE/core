# cand-0001-http-127-0-0-1-55191
- class: AuthZ
- score: 0.97
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:55191
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017041457-af8e64](evidence/01_evi-20261017041457-af8e64.json) tool=http_request score=0.5
- [evi-20261017041523-61d105](evidence/02_evi-20261017041523-61d105.json) tool=form_submit score=0.7
- [evi-20261017041537-4247ed](evidence/03_evi-20261017041537-4247ed.json) tool=form_submit score=0.7