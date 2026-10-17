# cand-0001-http-127-0-0-1-62592
- class: AuthZ
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62592
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017044123-ab1b30](evidence/01_evi-20261017044123-ab1b30.json) tool=http_request score=0.5
- [evi-20261017044144-f8521a](evidence/02_evi-20261017044144-f8521a.json) tool=form_submit score=0.7
- [evi-20261017044200-f60215](evidence/03_evi-20261017044200-f60215.json) tool=form_submit score=0.7