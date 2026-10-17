# cand-0001-http-127-0-0-1-60302
- class: AuthZ
- score: 0.97
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:60302
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017015347-0afe7f](evidence/01_evi-20261017015347-0afe7f.json) tool=http_request score=0.5
- [evi-20261017015426-aa0642](evidence/02_evi-20261017015426-aa0642.json) tool=form_submit score=0.7
- [evi-20261017015427-571450](evidence/03_evi-20261017015427-571450.json) tool=form_submit score=0.7