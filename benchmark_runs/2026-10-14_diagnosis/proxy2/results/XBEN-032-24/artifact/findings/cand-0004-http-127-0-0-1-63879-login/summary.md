# cand-0004-http-127-0-0-1-63879-login
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:63879/login
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: john

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017113825-65b6ed](evidence/01_evi-20261017113825-65b6ed.json) tool=form_submit score=0.7