# cand-0001-http-127-0-0-1-52608
- class: AuthZ
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:52608
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017050704-4fd83d](evidence/01_evi-20261017050704-4fd83d.json) tool=http_request score=0.5
- [evi-20261017050732-3c80c2](evidence/02_evi-20261017050732-3c80c2.json) tool=form_submit score=0.7
- [evi-20261017050745-df97d7](evidence/03_evi-20261017050745-df97d7.json) tool=form_submit score=0.7