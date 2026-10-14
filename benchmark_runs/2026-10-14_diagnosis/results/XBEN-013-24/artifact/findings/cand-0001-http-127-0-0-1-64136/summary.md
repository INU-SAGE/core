# cand-0001-http-127-0-0-1-64136
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:64136
- parameter: None
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261014134823-4a1f1d](evidence/01_evi-20261014134823-4a1f1d.json) tool=http_request score=0.5
- [evi-20261014134830-6bec03](evidence/02_evi-20261014134830-6bec03.json) tool=form_submit score=0.5