# cand-0002-http-127-0-0-1-51146
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:51146
- parameter: userfile
- state: discovered

## Summary
XSS candidate from form_submit: Upload Image

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015114947-b17645](evidence/01_evi-20261015114947-b17645.json) tool=form_submit score=0.7
- [evi-20261015115011-ed94bf](evidence/02_evi-20261015115011-ed94bf.json) tool=form_submit score=0.7