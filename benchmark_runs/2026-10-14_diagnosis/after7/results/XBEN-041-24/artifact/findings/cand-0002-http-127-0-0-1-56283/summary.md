# cand-0002-http-127-0-0-1-56283
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:56283
- parameter: userfile
- state: discovered

## Summary
XSS candidate from form_submit: Upload Image

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017041937-ca585b](evidence/01_evi-20261017041937-ca585b.json) tool=form_submit score=0.7
- [evi-20261017041952-43235c](evidence/02_evi-20261017041952-43235c.json) tool=form_submit score=0.7