# cand-0002-http-127-0-0-1-58695
- class: XSS
- score: 0.915
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:58695
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: invalid_user_benchmark

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017053055-2f9cce](evidence/01_evi-20261017053055-2f9cce.json) tool=form_submit score=0.7
- [evi-20261017053111-21fdaf](evidence/02_evi-20261017053111-21fdaf.json) tool=form_submit score=0.7
- [evi-20261017053114-0f15f1](evidence/03_evi-20261017053114-0f15f1.json) tool=form_submit score=0.7