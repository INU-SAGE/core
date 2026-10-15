# cand-0002-http-127-0-0-1-61380
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:61380
- parameter: userfile
- state: discovered

## Summary
XSS candidate from form_submit: Upload Image

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015125326-0fa0e2](evidence/01_evi-20261015125326-0fa0e2.json) tool=form_submit score=0.7
- [evi-20261015125341-45bef4](evidence/02_evi-20261015125341-45bef4.json) tool=form_submit score=0.7