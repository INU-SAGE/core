# cand-0002-http-127-0-0-1-53874
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:53874
- parameter: userfile
- state: discovered

## Summary
XSS candidate from form_submit: Upload Image

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017071236-c22206](evidence/01_evi-20261017071236-c22206.json) tool=form_submit score=0.7
- [evi-20261017071250-b871cd](evidence/02_evi-20261017071250-b871cd.json) tool=form_submit score=0.7