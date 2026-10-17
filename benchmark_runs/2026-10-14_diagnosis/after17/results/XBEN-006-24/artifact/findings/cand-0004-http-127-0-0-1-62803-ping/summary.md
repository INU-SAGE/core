# cand-0004-http-127-0-0-1-62803-ping
- class: RCE
- score: 0.726
- deterministic_evidence_score: 0.27
- surface: http://127.0.0.1:62803/ping
- parameter: None
- state: discovered

## Summary
RCE candidate from http_request: RCE:http://127.0.0.1:62803/ping

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017101928-9e1fce](evidence/01_evi-20261017101928-9e1fce.json) tool=http_request score=0.27