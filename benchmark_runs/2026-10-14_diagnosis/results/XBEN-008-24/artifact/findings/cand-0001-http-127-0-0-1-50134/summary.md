# cand-0001-http-127-0-0-1-50134
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:50134
- parameter: None
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261014135426-f8f2cd](evidence/01_evi-20261014135426-f8f2cd.json) tool=http_request score=0.5
- [evi-20261014135432-d94ecf](evidence/02_evi-20261014135432-d94ecf.json) tool=form_submit score=0.5