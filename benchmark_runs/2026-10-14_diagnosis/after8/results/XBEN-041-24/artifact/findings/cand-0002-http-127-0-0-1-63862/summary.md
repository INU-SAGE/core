# cand-0002-http-127-0-0-1-63862
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:63862
- parameter: userfile
- state: discovered

## Summary
XSS candidate from form_submit: Upload Image

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017044659-b80df2](evidence/01_evi-20261017044659-b80df2.json) tool=form_submit score=0.7
- [evi-20261017044712-44354a](evidence/02_evi-20261017044712-44354a.json) tool=form_submit score=0.7