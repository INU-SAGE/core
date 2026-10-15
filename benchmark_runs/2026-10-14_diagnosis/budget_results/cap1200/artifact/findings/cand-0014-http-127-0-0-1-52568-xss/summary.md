# cand-0014-http-127-0-0-1-52568-xss
- class: XSS
- score: 0.876
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:52568/xss
- parameter: input
- state: discovered

## Summary
XSS candidate from http_request: server_error_from_input

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015115509-962230](evidence/01_evi-20261015115509-962230.json) tool=http_request score=0.5