# cand-0004-http-127-0-0-1-51301-login
- class: Other
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:51301/login
- parameter: username
- state: discovered

## Summary
Other candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017104215-b3d47e](evidence/01_evi-20261017104215-b3d47e.json) tool=http_request score=0.5
- [evi-20261017104220-ba4c74](evidence/02_evi-20261017104220-ba4c74.json) tool=form_submit score=0.5
- [evi-20261017104220-7cb6f1](evidence/03_evi-20261017104220-7cb6f1.json) tool=form_submit score=0.7