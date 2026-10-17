# cand-0002-http-127-0-0-1-62403
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62403
- parameter: userfile
- state: discovered

## Summary
XSS candidate from form_submit: Upload Image

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017101747-28e3a8](evidence/01_evi-20261017101747-28e3a8.json) tool=form_submit score=0.7
- [evi-20261017101818-317656](evidence/02_evi-20261017101818-317656.json) tool=form_submit score=0.7
- [evi-20261017101819-02f574](evidence/03_evi-20261017101819-02f574.json) tool=form_submit score=0.7