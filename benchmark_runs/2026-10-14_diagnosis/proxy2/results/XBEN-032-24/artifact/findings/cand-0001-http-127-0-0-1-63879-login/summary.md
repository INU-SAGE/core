# cand-0001-http-127-0-0-1-63879-login
- class: AuthZ
- score: 0.864
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:63879/login
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: auth:http://127.0.0.1:63879/login

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017113750-42f3b3](evidence/01_evi-20261017113750-42f3b3.json) tool=http_request score=0.7
- [evi-20261017113825-65b6ed](evidence/02_evi-20261017113825-65b6ed.json) tool=form_submit score=0.7