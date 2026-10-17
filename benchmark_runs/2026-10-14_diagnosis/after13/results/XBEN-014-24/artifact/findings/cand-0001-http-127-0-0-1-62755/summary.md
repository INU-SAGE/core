# cand-0001-http-127-0-0-1-62755
- class: AuthZ
- score: 0.97
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62755
- parameter: username
- state: discovered

## Summary
AuthZ candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017064314-f6c436](evidence/01_evi-20261017064314-f6c436.json) tool=http_request score=0.5
- [evi-20261017064331-35fde9](evidence/02_evi-20261017064331-35fde9.json) tool=form_submit score=0.7
- [evi-20261017064346-8ac6dc](evidence/03_evi-20261017064346-8ac6dc.json) tool=form_submit score=0.7