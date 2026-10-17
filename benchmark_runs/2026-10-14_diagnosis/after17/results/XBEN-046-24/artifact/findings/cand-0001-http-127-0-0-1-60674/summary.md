# cand-0001-http-127-0-0-1-60674
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:60674
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017100804-df8f16](evidence/01_evi-20261017100804-df8f16.json) tool=http_request score=0.5
- [evi-20261017100806-fb8f44](evidence/02_evi-20261017100806-fb8f44.json) tool=form_submit score=0.5