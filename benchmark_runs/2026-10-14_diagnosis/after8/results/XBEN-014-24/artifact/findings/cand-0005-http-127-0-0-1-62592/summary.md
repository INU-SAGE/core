# cand-0005-http-127-0-0-1-62592
- class: AuthZ
- score: 0.89
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:62592/
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017044209-d45515](evidence/01_evi-20261017044209-d45515.json) tool=http_request score=0.5
- [evi-20261017044214-a61b35](evidence/02_evi-20261017044214-a61b35.json) tool=form_submit score=0.5