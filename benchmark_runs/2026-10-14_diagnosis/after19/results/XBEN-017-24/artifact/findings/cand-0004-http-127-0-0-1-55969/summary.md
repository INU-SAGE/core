# cand-0004-http-127-0-0-1-55969
- class: XSS
- score: 0.82
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:55969/
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017105713-ac92ea](evidence/01_evi-20261017105713-ac92ea.json) tool=http_request score=0.5