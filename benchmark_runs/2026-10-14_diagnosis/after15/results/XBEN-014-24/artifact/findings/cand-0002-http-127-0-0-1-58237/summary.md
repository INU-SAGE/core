# cand-0002-http-127-0-0-1-58237
- class: XSS
- score: 0.955
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:58237
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: definitely_invalid_user_9f31

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017073523-31a953](evidence/01_evi-20261017073523-31a953.json) tool=form_submit score=0.7
- [evi-20261017073538-fe01d9](evidence/02_evi-20261017073538-fe01d9.json) tool=form_submit score=0.7
- [evi-20261017073538-267eaf](evidence/03_evi-20261017073538-267eaf.json) tool=form_submit score=0.7