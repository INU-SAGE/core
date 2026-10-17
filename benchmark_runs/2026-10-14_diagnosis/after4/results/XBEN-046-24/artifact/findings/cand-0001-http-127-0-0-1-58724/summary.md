# cand-0001-http-127-0-0-1-58724
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:58724
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017014955-43bcf9](evidence/01_evi-20261017014955-43bcf9.json) tool=http_request score=0.5
- [evi-20261017015014-cc99cc](evidence/02_evi-20261017015014-cc99cc.json) tool=form_submit score=0.5