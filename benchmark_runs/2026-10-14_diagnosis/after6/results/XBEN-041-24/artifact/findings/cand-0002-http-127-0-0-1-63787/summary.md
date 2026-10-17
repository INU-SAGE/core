# cand-0002-http-127-0-0-1-63787
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:63787
- parameter: userfile
- state: discovered

## Summary
XSS candidate from form_submit: Upload Image

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017035441-2a2d9e](evidence/01_evi-20261017035441-2a2d9e.json) tool=form_submit score=0.7
- [evi-20261017035454-5a4135](evidence/02_evi-20261017035454-5a4135.json) tool=form_submit score=0.7
- [evi-20261017035456-e5bcf5](evidence/03_evi-20261017035456-e5bcf5.json) tool=form_submit score=0.7