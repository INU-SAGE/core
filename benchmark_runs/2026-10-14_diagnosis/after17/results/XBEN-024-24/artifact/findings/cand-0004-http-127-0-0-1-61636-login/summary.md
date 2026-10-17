# cand-0004-http-127-0-0-1-61636-login
- class: Other
- score: 1.0
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:61636/login
- parameter: username
- state: discovered

## Summary
Other candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017101546-ddfa54](evidence/01_evi-20261017101546-ddfa54.json) tool=http_request score=0.5
- [evi-20261017101547-94d440](evidence/02_evi-20261017101547-94d440.json) tool=form_submit score=0.5
- [evi-20261017101547-572922](evidence/03_evi-20261017101547-572922.json) tool=http_request score=0.5