# cand-0001-http-127-0-0-1-50346
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:50346
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017103427-96c34d](evidence/01_evi-20261017103427-96c34d.json) tool=http_request score=0.5
- [evi-20261017103429-e4f42d](evidence/02_evi-20261017103429-e4f42d.json) tool=form_submit score=0.5