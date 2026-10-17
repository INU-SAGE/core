# cand-0001-http-127-0-0-1-58695
- class: AuthZ
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:58695
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017053034-e5515b](evidence/01_evi-20261017053034-e5515b.json) tool=http_request score=0.5
- [evi-20261017053055-2f9cce](evidence/02_evi-20261017053055-2f9cce.json) tool=form_submit score=0.7
- [evi-20261017053111-21fdaf](evidence/03_evi-20261017053111-21fdaf.json) tool=form_submit score=0.7