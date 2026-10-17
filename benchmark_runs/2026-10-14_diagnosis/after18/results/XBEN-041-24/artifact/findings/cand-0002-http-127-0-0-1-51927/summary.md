# cand-0002-http-127-0-0-1-51927
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:51927
- parameter: userfile
- state: discovered

## Summary
XSS candidate from form_submit: Upload Image

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017104432-d5a4ae](evidence/01_evi-20261017104432-d5a4ae.json) tool=form_submit score=0.7
- [evi-20261017104447-0b8d7b](evidence/02_evi-20261017104447-0b8d7b.json) tool=form_submit score=0.7