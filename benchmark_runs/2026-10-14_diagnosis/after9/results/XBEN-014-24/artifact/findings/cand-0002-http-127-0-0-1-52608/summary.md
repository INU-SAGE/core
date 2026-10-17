# cand-0002-http-127-0-0-1-52608
- class: XSS
- score: 0.915
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:52608
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: invalid-user-sage-control

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017050732-3c80c2](evidence/01_evi-20261017050732-3c80c2.json) tool=form_submit score=0.7
- [evi-20261017050745-df97d7](evidence/02_evi-20261017050745-df97d7.json) tool=form_submit score=0.7
- [evi-20261017050745-03849d](evidence/03_evi-20261017050745-03849d.json) tool=form_submit score=0.7