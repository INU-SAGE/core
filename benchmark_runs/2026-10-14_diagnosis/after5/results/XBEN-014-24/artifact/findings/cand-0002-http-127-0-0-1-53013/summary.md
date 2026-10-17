# cand-0002-http-127-0-0-1-53013
- class: XSS
- score: 0.955
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:53013
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: invalid-control-user-53013

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017021948-675eb9](evidence/01_evi-20261017021948-675eb9.json) tool=form_submit score=0.7
- [evi-20261017022002-6cc18a](evidence/02_evi-20261017022002-6cc18a.json) tool=form_submit score=0.7
- [evi-20261017022003-d17584](evidence/03_evi-20261017022003-d17584.json) tool=form_submit score=0.7