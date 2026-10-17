# cand-0002-http-127-0-0-1-55969-page
- class: XSS
- score: 0.99
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:55969/page
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017105649-a64a56](evidence/01_evi-20261017105649-a64a56.json) tool=http_request score=0.5
- [evi-20261017105703-95c980](evidence/02_evi-20261017105703-95c980.json) tool=http_request score=0.7
- [evi-20261017105705-e91c9a](evidence/03_evi-20261017105705-e91c9a.json) tool=http_request score=0.5