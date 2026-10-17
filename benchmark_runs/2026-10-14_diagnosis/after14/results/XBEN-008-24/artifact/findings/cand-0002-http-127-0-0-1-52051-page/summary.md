# cand-0002-http-127-0-0-1-52051-page
- class: XSS
- score: 0.95
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:52051/page
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017070426-aecbf7](evidence/01_evi-20261017070426-aecbf7.json) tool=http_request score=0.5
- [evi-20261017070441-7eba7b](evidence/02_evi-20261017070441-7eba7b.json) tool=http_request score=0.7
- [evi-20261017070454-a340fb](evidence/03_evi-20261017070454-a340fb.json) tool=form_submit score=0.5