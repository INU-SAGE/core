# cand-0002-http-127-0-0-1-55191
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:55191
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: invalid-user-evidence-baseline

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017041523-61d105](evidence/01_evi-20261017041523-61d105.json) tool=form_submit score=0.7
- [evi-20261017041537-4247ed](evidence/02_evi-20261017041537-4247ed.json) tool=form_submit score=0.7
- [evi-20261017041537-17a76f](evidence/03_evi-20261017041537-17a76f.json) tool=form_submit score=0.7