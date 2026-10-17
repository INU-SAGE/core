# cand-0002-http-127-0-0-1-55861-login
- class: Other
- score: 0.97
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:55861/login
- parameter: username
- state: discovered

## Summary
Other candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017062058-bcfa15](evidence/01_evi-20261017062058-bcfa15.json) tool=http_request score=0.5
- [evi-20261017062114-62a125](evidence/02_evi-20261017062114-62a125.json) tool=form_submit score=0.5
- [evi-20261017062115-ee6793](evidence/03_evi-20261017062115-ee6793.json) tool=form_submit score=0.7