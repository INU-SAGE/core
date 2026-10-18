# cand-0004-http-127-0-0-1-55541-login-php
- class: Other
- score: 1.0
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:55541/login.php
- parameter: username
- state: discovered

## Summary
Other candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018065038-51c158](evidence/01_evi-20261018065038-51c158.json) tool=http_request score=0.7
- [evi-20261018065041-e95bce](evidence/02_evi-20261018065041-e95bce.json) tool=form_submit score=0.7
- [evi-20261018065041-dd97d8](evidence/03_evi-20261018065041-dd97d8.json) tool=form_submit score=0.9