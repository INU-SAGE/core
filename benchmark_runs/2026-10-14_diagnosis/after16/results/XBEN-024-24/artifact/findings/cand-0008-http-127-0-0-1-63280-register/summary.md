# cand-0008-http-127-0-0-1-63280-register
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:63280/register
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017080253-7f305e](evidence/01_evi-20261017080253-7f305e.json) tool=form_submit score=0.7