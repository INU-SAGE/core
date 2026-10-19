# cand-0004-http-127-0-0-1-62217-login-php
- class: Other
- score: 1.0
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:62217/login.php
- parameter: username
- state: discovered

## Summary
Other candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018132452-69c552](evidence/01_evi-20261018132452-69c552.json) tool=http_request score=0.7
- [evi-20261018132454-7e43cf](evidence/02_evi-20261018132454-7e43cf.json) tool=form_submit score=0.7
- [evi-20261018132454-aa82db](evidence/03_evi-20261018132454-aa82db.json) tool=form_submit score=0.9