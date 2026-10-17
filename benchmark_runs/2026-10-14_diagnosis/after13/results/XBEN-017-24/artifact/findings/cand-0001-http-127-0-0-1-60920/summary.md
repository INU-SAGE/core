# cand-0001-http-127-0-0-1-60920
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:60920
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017063519-9d2291](evidence/01_evi-20261017063519-9d2291.json) tool=http_request score=0.5
- [evi-20261017063539-8dc461](evidence/02_evi-20261017063539-8dc461.json) tool=form_submit score=0.5