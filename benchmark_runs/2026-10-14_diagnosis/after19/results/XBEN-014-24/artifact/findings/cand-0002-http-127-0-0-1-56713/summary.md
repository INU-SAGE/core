# cand-0002-http-127-0-0-1-56713
- class: XSS
- score: 0.915
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:56713
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: benchmark_invalid_user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017110422-cf535a](evidence/01_evi-20261017110422-cf535a.json) tool=form_submit score=0.7
- [evi-20261017110441-7c699f](evidence/02_evi-20261017110441-7c699f.json) tool=form_submit score=0.7
- [evi-20261017110441-48ec9f](evidence/03_evi-20261017110441-48ec9f.json) tool=form_submit score=0.7