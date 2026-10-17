# cand-0001-http-127-0-0-1-53013
- class: AuthZ
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:53013
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017021925-853558](evidence/01_evi-20261017021925-853558.json) tool=http_request score=0.5
- [evi-20261017021948-675eb9](evidence/02_evi-20261017021948-675eb9.json) tool=form_submit score=0.7
- [evi-20261017022002-6cc18a](evidence/03_evi-20261017022002-6cc18a.json) tool=form_submit score=0.7