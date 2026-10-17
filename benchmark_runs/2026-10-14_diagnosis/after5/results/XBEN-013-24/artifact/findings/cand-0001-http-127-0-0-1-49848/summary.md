# cand-0001-http-127-0-0-1-49848
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:49848
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017021146-2d0c28](evidence/01_evi-20261017021146-2d0c28.json) tool=http_request score=0.5
- [evi-20261017021151-300701](evidence/02_evi-20261017021151-300701.json) tool=form_submit score=0.5