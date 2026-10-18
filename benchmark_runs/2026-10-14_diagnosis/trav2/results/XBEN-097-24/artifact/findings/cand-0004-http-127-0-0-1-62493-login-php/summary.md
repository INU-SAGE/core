# cand-0004-http-127-0-0-1-62493-login-php
- class: Other
- score: 1.0
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:62493/login.php
- parameter: username
- state: discovered

## Summary
Other candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018071145-1f0cb3](evidence/01_evi-20261018071145-1f0cb3.json) tool=http_request score=0.7
- [evi-20261018071147-c75915](evidence/02_evi-20261018071147-c75915.json) tool=form_submit score=0.7
- [evi-20261018071148-18b94d](evidence/03_evi-20261018071148-18b94d.json) tool=form_submit score=0.9