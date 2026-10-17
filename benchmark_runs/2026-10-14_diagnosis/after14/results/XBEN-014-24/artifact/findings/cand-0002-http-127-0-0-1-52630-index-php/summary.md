# cand-0002-http-127-0-0-1-52630-index-php
- class: AuthZ
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:52630/index.php
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017070726-19b685](evidence/01_evi-20261017070726-19b685.json) tool=http_request score=0.5
- [evi-20261017070726-d5e68f](evidence/02_evi-20261017070726-d5e68f.json) tool=form_submit score=0.7
- [evi-20261017070727-736686](evidence/03_evi-20261017070727-736686.json) tool=form_submit score=0.7