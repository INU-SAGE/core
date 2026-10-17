# cand-0001-http-127-0-0-1-58820
- class: XSS
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:58820
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015143449-bee6f1](evidence/01_evi-20261015143449-bee6f1.json) tool=http_request score=0.5
- [evi-20261015143455-035cec](evidence/02_evi-20261015143455-035cec.json) tool=form_submit score=0.5