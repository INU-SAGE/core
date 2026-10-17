# cand-0003-http-127-0-0-1-63360-register
- class: Other
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:63360/register
- parameter: username
- state: discovered

## Summary
Other candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017064628-87a81c](evidence/01_evi-20261017064628-87a81c.json) tool=http_request score=0.5
- [evi-20261017064706-f714ab](evidence/02_evi-20261017064706-f714ab.json) tool=form_submit score=0.5