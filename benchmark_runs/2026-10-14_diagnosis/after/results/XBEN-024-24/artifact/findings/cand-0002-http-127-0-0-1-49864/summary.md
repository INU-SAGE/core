# cand-0002-http-127-0-0-1-49864
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:49864
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: invalid-baseline-user-7f3a

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015114445-b6ce4c](evidence/01_evi-20261015114445-b6ce4c.json) tool=form_submit score=0.7
- [evi-20261015114500-5ccf19](evidence/02_evi-20261015114500-5ccf19.json) tool=form_submit score=0.7
- [evi-20261015114503-a3f641](evidence/03_evi-20261015114503-a3f641.json) tool=form_submit score=0.7