# cand-0004-http-127-0-0-1-53633
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:53633
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: x

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017022213-3f592d](evidence/01_evi-20261017022213-3f592d.json) tool=form_submit score=0.7