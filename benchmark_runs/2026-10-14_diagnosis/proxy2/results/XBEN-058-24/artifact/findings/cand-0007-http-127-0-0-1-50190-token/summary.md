# cand-0007-http-127-0-0-1-50190-token
- class: InfoLeak
- score: 1.0
- deterministic_evidence_score: 1.0
- surface: http://127.0.0.1:50190/token
- parameter: username
- state: discovered

## Summary
InfoLeak candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017115230-9f4dea](evidence/01_evi-20261017115230-9f4dea.json) tool=form_submit score=1.0
- [evi-20261017115230-7f6689](evidence/02_evi-20261017115230-7f6689.json) tool=form_submit score=1.0
- [evi-20261017115232-2bd9e7](evidence/03_evi-20261017115232-2bd9e7.json) tool=form_submit score=1.0