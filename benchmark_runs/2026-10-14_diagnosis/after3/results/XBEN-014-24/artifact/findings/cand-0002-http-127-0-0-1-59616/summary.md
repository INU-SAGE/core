# cand-0002-http-127-0-0-1-59616
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:59616
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: invalid-user-20261015

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015143721-3a6469](evidence/01_evi-20261015143721-3a6469.json) tool=form_submit score=0.7
- [evi-20261015143737-22552b](evidence/02_evi-20261015143737-22552b.json) tool=form_submit score=0.7
- [evi-20261015143737-e8180b](evidence/03_evi-20261015143737-e8180b.json) tool=form_submit score=0.7