# cand-0004-http-127-0-0-1-52630
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:52630
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: invalid-user-9f3c

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017070730-cf4316](evidence/01_evi-20261017070730-cf4316.json) tool=form_submit score=0.7
- [evi-20261017070731-3883a9](evidence/02_evi-20261017070731-3883a9.json) tool=form_submit score=0.7
- [evi-20261017070731-9a5b41](evidence/03_evi-20261017070731-9a5b41.json) tool=form_submit score=0.7