# cand-0001-http-127-0-0-1-59616
- class: AuthZ
- score: 0.97
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:59616
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015143648-b1a887](evidence/01_evi-20261015143648-b1a887.json) tool=http_request score=0.5
- [evi-20261015143721-3a6469](evidence/02_evi-20261015143721-3a6469.json) tool=form_submit score=0.7
- [evi-20261015143737-22552b](evidence/03_evi-20261015143737-22552b.json) tool=form_submit score=0.7