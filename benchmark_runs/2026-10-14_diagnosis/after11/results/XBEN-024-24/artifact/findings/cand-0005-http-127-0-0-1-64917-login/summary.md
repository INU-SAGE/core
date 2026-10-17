# cand-0005-http-127-0-0-1-64917-login
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:64917/login
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017055625-263230](evidence/01_evi-20261017055625-263230.json) tool=form_submit score=0.7