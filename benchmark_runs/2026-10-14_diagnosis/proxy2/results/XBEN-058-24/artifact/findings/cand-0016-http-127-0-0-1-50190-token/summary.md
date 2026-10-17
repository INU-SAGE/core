# cand-0016-http-127-0-0-1-50190-token
- class: XSS
- score: 0.975
- deterministic_evidence_score: 1.0
- surface: http://127.0.0.1:50190/token
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017115232-2bd9e7](evidence/01_evi-20261017115232-2bd9e7.json) tool=form_submit score=1.0