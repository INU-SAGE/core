# cand-0002-http-127-0-0-1-62592
- class: XSS
- score: 0.955
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62592
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: invalid-control-user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017044144-f8521a](evidence/01_evi-20261017044144-f8521a.json) tool=form_submit score=0.7
- [evi-20261017044200-f60215](evidence/02_evi-20261017044200-f60215.json) tool=form_submit score=0.7
- [evi-20261017044201-42066d](evidence/03_evi-20261017044201-42066d.json) tool=form_submit score=0.7