# cand-0001-http-127-0-0-1-57132
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:57132
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017014602-89f38b](evidence/01_evi-20261017014602-89f38b.json) tool=http_request score=0.5
- [evi-20261017014607-5d029e](evidence/02_evi-20261017014607-5d029e.json) tool=form_submit score=0.5