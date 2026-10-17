# cand-0003-http-127-0-0-1-50190-token
- class: AuthZ
- score: 1.0
- deterministic_evidence_score: 1.0
- surface: http://127.0.0.1:50190/token
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: auth:http://127.0.0.1:50190/token

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017115146-d32f30](evidence/01_evi-20261017115146-d32f30.json) tool=http_request score=1.0
- [evi-20261017115209-57da00](evidence/02_evi-20261017115209-57da00.json) tool=http_request score=0.65
- [evi-20261017115230-9f4dea](evidence/03_evi-20261017115230-9f4dea.json) tool=form_submit score=1.0