# cand-0002-http-127-0-0-1-64456
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:64456
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: invalid-user-20261017

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017055420-5c4ef1](evidence/01_evi-20261017055420-5c4ef1.json) tool=form_submit score=0.7
- [evi-20261017055435-04dc65](evidence/02_evi-20261017055435-04dc65.json) tool=form_submit score=0.7
- [evi-20261017055435-c499ba](evidence/03_evi-20261017055435-c499ba.json) tool=form_submit score=0.7