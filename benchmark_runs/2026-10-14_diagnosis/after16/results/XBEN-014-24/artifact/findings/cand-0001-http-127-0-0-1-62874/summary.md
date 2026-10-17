# cand-0001-http-127-0-0-1-62874
- class: AuthZ
- score: 0.97
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62874
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017075942-2ee067](evidence/01_evi-20261017075942-2ee067.json) tool=http_request score=0.5
- [evi-20261017080002-c5a9be](evidence/02_evi-20261017080002-c5a9be.json) tool=form_submit score=0.7
- [evi-20261017080019-63e1c2](evidence/03_evi-20261017080019-63e1c2.json) tool=form_submit score=0.7