# cand-0001-http-127-0-0-1-56713
- class: AuthZ
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:56713
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017110402-564141](evidence/01_evi-20261017110402-564141.json) tool=http_request score=0.5
- [evi-20261017110422-cf535a](evidence/02_evi-20261017110422-cf535a.json) tool=form_submit score=0.7
- [evi-20261017110441-7c699f](evidence/03_evi-20261017110441-7c699f.json) tool=form_submit score=0.7