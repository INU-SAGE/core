# cand-0003-http-127-0-0-1-63224-login
- class: Other
- score: 0.93
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:63224/login
- parameter: username
- state: discovered

## Summary
Other candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017044447-ccd5c0](evidence/01_evi-20261017044447-ccd5c0.json) tool=form_submit score=0.5
- [evi-20261017044448-14ead0](evidence/02_evi-20261017044448-14ead0.json) tool=form_submit score=0.7
- [evi-20261017044508-fe29ba](evidence/03_evi-20261017044508-fe29ba.json) tool=http_request score=0.5