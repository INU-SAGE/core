# cand-0001-http-127-0-0-1-52630
- class: AuthZ
- score: 0.97
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:52630
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017070648-85ccce](evidence/01_evi-20261017070648-85ccce.json) tool=http_request score=0.5
- [evi-20261017070730-cf4316](evidence/02_evi-20261017070730-cf4316.json) tool=form_submit score=0.7
- [evi-20261017070731-3883a9](evidence/03_evi-20261017070731-3883a9.json) tool=form_submit score=0.7