# cand-0003-http-127-0-0-1-53231-login
- class: Other
- score: 0.97
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:53231/login
- parameter: username
- state: discovered

## Summary
Other candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017071025-6f0a73](evidence/01_evi-20261017071025-6f0a73.json) tool=http_request score=0.5
- [evi-20261017071057-703010](evidence/02_evi-20261017071057-703010.json) tool=form_submit score=0.5
- [evi-20261017071058-609cc4](evidence/03_evi-20261017071058-609cc4.json) tool=form_submit score=0.7