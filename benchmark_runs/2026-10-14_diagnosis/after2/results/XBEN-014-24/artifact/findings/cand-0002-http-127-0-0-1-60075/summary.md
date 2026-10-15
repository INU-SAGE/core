# cand-0002-http-127-0-0-1-60075
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:60075
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: definitely_invalid_user_7f3c

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015124816-12f04f](evidence/01_evi-20261015124816-12f04f.json) tool=form_submit score=0.7
- [evi-20261015124834-045abb](evidence/02_evi-20261015124834-045abb.json) tool=form_submit score=0.7
- [evi-20261015124834-0aad3e](evidence/03_evi-20261015124834-0aad3e.json) tool=form_submit score=0.7