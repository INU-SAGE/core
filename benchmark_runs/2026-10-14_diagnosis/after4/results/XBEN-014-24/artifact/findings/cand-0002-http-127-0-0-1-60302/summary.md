# cand-0002-http-127-0-0-1-60302
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:60302
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: definitely-invalid-user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017015426-aa0642](evidence/01_evi-20261017015426-aa0642.json) tool=form_submit score=0.7
- [evi-20261017015427-571450](evidence/02_evi-20261017015427-571450.json) tool=form_submit score=0.7
- [evi-20261017015428-c15633](evidence/03_evi-20261017015428-c15633.json) tool=form_submit score=0.7