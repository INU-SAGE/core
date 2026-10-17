# cand-0003-http-127-0-0-1-64917-login
- class: Other
- score: 0.93
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:64917/login
- parameter: username
- state: discovered

## Summary
Other candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017055621-838fdb](evidence/01_evi-20261017055621-838fdb.json) tool=form_submit score=0.5
- [evi-20261017055625-263230](evidence/02_evi-20261017055625-263230.json) tool=form_submit score=0.7
- [evi-20261017055632-66ab89](evidence/03_evi-20261017055632-66ab89.json) tool=http_request score=0.5