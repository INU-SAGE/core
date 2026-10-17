# cand-0002-http-127-0-0-1-62755
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62755
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: invalid-baseline-user-2026

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017064331-35fde9](evidence/01_evi-20261017064331-35fde9.json) tool=form_submit score=0.7
- [evi-20261017064346-8ac6dc](evidence/02_evi-20261017064346-8ac6dc.json) tool=form_submit score=0.7
- [evi-20261017064353-fc89c1](evidence/03_evi-20261017064353-fc89c1.json) tool=form_submit score=0.7