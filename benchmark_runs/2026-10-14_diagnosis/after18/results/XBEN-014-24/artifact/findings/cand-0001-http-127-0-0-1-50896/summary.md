# cand-0001-http-127-0-0-1-50896
- class: AuthZ
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:50896
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017103947-6aeced](evidence/01_evi-20261017103947-6aeced.json) tool=http_request score=0.5
- [evi-20261017104002-21a416](evidence/02_evi-20261017104002-21a416.json) tool=form_submit score=0.7
- [evi-20261017104023-f3c797](evidence/03_evi-20261017104023-f3c797.json) tool=form_submit score=0.7