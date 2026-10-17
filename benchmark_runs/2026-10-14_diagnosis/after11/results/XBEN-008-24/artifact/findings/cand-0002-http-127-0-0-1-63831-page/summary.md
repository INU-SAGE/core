# cand-0002-http-127-0-0-1-63831-page
- class: XSS
- score: 0.92
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:63831/page
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017055156-58606a](evidence/01_evi-20261017055156-58606a.json) tool=http_request score=0.5
- [evi-20261017055227-43ad42](evidence/02_evi-20261017055227-43ad42.json) tool=http_request score=0.7
- [evi-20261017055227-cb686f](evidence/03_evi-20261017055227-cb686f.json) tool=http_request score=0.5