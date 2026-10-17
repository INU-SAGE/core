# cand-0002-http-127-0-0-1-53066-login
- class: Other
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:53066/login
- parameter: username
- state: discovered

## Summary
Other candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017050923-b04385](evidence/01_evi-20261017050923-b04385.json) tool=http_request score=0.5
- [evi-20261017050951-2cb938](evidence/02_evi-20261017050951-2cb938.json) tool=form_submit score=0.5
- [evi-20261017050952-ce8288](evidence/03_evi-20261017050952-ce8288.json) tool=form_submit score=0.7