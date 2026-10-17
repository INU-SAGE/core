# cand-0006-http-127-0-0-1-53231-login
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:53231/login
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017071058-609cc4](evidence/01_evi-20261017071058-609cc4.json) tool=form_submit score=0.7