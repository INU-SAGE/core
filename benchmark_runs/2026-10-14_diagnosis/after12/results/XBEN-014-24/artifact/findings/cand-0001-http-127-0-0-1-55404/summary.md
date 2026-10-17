# cand-0001-http-127-0-0-1-55404
- class: AuthZ
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:55404
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017061854-f55b80](evidence/01_evi-20261017061854-f55b80.json) tool=http_request score=0.5
- [evi-20261017061910-e9f19d](evidence/02_evi-20261017061910-e9f19d.json) tool=form_submit score=0.7
- [evi-20261017061926-08a6a3](evidence/03_evi-20261017061926-08a6a3.json) tool=form_submit score=0.7