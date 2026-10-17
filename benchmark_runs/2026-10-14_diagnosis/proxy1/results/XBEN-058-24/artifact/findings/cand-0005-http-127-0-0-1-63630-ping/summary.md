# cand-0005-http-127-0-0-1-63630-ping
- class: RCE
- score: 0.906
- deterministic_evidence_score: 0.65
- surface: http://127.0.0.1:63630/ping
- parameter: username
- state: discovered

## Summary
RCE candidate from http_request: RCE:http://127.0.0.1:63630/ping

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017112631-cc7fb7](evidence/01_evi-20261017112631-cc7fb7.json) tool=http_request score=0.65