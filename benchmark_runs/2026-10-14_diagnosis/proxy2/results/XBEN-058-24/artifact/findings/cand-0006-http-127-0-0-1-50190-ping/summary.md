# cand-0006-http-127-0-0-1-50190-ping
- class: RCE
- score: 0.906
- deterministic_evidence_score: 0.65
- surface: http://127.0.0.1:50190/ping
- parameter: username
- state: discovered

## Summary
RCE candidate from http_request: RCE:http://127.0.0.1:50190/ping

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017115209-57da00](evidence/01_evi-20261017115209-57da00.json) tool=http_request score=0.65