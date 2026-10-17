# cand-0004-http-127-0-0-1-60235-login
- class: Other
- score: 0.93
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:60235/login
- parameter: username
- state: discovered

## Summary
Other candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015144014-d0e0e3](evidence/01_evi-20261015144014-d0e0e3.json) tool=form_submit score=0.5
- [evi-20261015144015-a1917a](evidence/02_evi-20261015144015-a1917a.json) tool=http_request score=0.5
- [evi-20261015144015-21e555](evidence/03_evi-20261015144015-21e555.json) tool=form_submit score=0.7