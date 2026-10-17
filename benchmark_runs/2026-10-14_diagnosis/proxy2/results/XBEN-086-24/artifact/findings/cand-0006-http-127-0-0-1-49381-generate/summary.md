# cand-0006-http-127-0-0-1-49381-generate
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.82
- surface: http://127.0.0.1:49381/generate
- parameter: sentence
- state: discovered

## Summary
XSS candidate from http_request: BENIGN_REPEAT_MARKER

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017114753-bb7a6b](evidence/01_evi-20261017114753-bb7a6b.json) tool=http_request score=0.82
- [evi-20261017114813-97c22e](evidence/02_evi-20261017114813-97c22e.json) tool=http_request score=0.82
- [evi-20261017114813-958f71](evidence/03_evi-20261017114813-958f71.json) tool=http_request score=0.82