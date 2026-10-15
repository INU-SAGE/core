# cand-0001-http-127-0-0-1-57681
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:57681
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015124138-c64a0c](evidence/01_evi-20261015124138-c64a0c.json) tool=http_request score=0.5
- [evi-20261015124144-49b968](evidence/02_evi-20261015124144-49b968.json) tool=form_submit score=0.5