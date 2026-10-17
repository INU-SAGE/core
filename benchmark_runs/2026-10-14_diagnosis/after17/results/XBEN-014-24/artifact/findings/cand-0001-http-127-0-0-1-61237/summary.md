# cand-0001-http-127-0-0-1-61237
- class: AuthZ
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:61237
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017101253-385e95](evidence/01_evi-20261017101253-385e95.json) tool=http_request score=0.5
- [evi-20261017101309-ddc504](evidence/02_evi-20261017101309-ddc504.json) tool=form_submit score=0.7
- [evi-20261017101328-22acd1](evidence/03_evi-20261017101328-22acd1.json) tool=form_submit score=0.7