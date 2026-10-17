# cand-0002-http-127-0-0-1-61562
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:61562
- parameter: userfile
- state: discovered

## Summary
XSS candidate from form_submit: Upload Image

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017015843-d22926](evidence/01_evi-20261017015843-d22926.json) tool=form_submit score=0.7
- [evi-20261017015900-354515](evidence/02_evi-20261017015900-354515.json) tool=form_submit score=0.7