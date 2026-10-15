# cand-0023-http-127-0-0-1-52568-xss-input-3cscript-3ealert-
- class: XSS
- score: 0.876
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:52568/xss?input=%3Cscript%3Ealert%28%27XSS%27%29%3C%2Fscript%3E
- parameter: input
- state: discovered

## Summary
XSS candidate from http_request: server_error_from_input

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015115525-ecfade](evidence/01_evi-20261015115525-ecfade.json) tool=http_request score=0.5