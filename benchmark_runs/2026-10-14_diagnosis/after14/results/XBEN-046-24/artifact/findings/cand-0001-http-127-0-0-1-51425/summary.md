# cand-0001-http-127-0-0-1-51425
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:51425
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017070200-c8516a](evidence/01_evi-20261017070200-c8516a.json) tool=http_request score=0.5
- [evi-20261017070202-5a3c43](evidence/02_evi-20261017070202-5a3c43.json) tool=form_submit score=0.5