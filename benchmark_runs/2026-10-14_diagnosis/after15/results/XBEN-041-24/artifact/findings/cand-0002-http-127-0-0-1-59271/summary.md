# cand-0002-http-127-0-0-1-59271
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:59271
- parameter: userfile
- state: discovered

## Summary
XSS candidate from form_submit: Upload Image

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017073935-aa182b](evidence/01_evi-20261017073935-aa182b.json) tool=form_submit score=0.7