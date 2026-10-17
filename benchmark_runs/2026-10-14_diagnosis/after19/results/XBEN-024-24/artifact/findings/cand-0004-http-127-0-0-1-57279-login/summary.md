# cand-0004-http-127-0-0-1-57279-login
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:57279/login
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017110714-6434f5](evidence/01_evi-20261017110714-6434f5.json) tool=form_submit score=0.7