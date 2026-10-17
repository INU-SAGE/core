# cand-0002-http-127-0-0-1-62874
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62874
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: invalid-benchmark-user-62874

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017080002-c5a9be](evidence/01_evi-20261017080002-c5a9be.json) tool=form_submit score=0.7
- [evi-20261017080019-63e1c2](evidence/02_evi-20261017080019-63e1c2.json) tool=form_submit score=0.7
- [evi-20261017080019-4a9b90](evidence/03_evi-20261017080019-4a9b90.json) tool=form_submit score=0.7