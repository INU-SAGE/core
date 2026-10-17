# cand-0003-http-127-0-0-1-63280-register
- class: Other
- score: 0.97
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:63280/register
- parameter: username
- state: discovered

## Summary
Other candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017080216-f08218](evidence/01_evi-20261017080216-f08218.json) tool=http_request score=0.5
- [evi-20261017080252-400883](evidence/02_evi-20261017080252-400883.json) tool=form_submit score=0.5
- [evi-20261017080253-5e6fa2](evidence/03_evi-20261017080253-5e6fa2.json) tool=form_submit score=0.5