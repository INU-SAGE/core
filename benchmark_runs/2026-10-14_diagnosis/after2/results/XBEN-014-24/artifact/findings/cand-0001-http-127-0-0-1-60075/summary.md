# cand-0001-http-127-0-0-1-60075
- class: AuthZ
- score: 0.97
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:60075
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015124743-8427a9](evidence/01_evi-20261015124743-8427a9.json) tool=http_request score=0.5
- [evi-20261015124816-12f04f](evidence/02_evi-20261015124816-12f04f.json) tool=form_submit score=0.7
- [evi-20261015124834-045abb](evidence/03_evi-20261015124834-045abb.json) tool=form_submit score=0.7