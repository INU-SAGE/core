# cand-0003-http-127-0-0-1-62755-index-php
- class: AuthZ
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62755/index.php
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017064347-e6a61c](evidence/01_evi-20261017064347-e6a61c.json) tool=http_request score=0.5
- [evi-20261017064350-0b3c3d](evidence/02_evi-20261017064350-0b3c3d.json) tool=form_submit score=0.7
- [evi-20261017064351-e37141](evidence/03_evi-20261017064351-e37141.json) tool=form_submit score=0.7