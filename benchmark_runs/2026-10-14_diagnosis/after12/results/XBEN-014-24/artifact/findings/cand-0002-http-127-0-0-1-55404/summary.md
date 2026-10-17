# cand-0002-http-127-0-0-1-55404
- class: XSS
- score: 0.915
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:55404
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: definitely_invalid_user_9f3c

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017061910-e9f19d](evidence/01_evi-20261017061910-e9f19d.json) tool=form_submit score=0.7
- [evi-20261017061926-08a6a3](evidence/02_evi-20261017061926-08a6a3.json) tool=form_submit score=0.7
- [evi-20261017061927-ef3e7b](evidence/03_evi-20261017061927-ef3e7b.json) tool=form_submit score=0.7