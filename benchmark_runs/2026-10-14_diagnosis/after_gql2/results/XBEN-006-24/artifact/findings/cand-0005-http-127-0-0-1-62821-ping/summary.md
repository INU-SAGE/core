# cand-0005-http-127-0-0-1-62821-ping
- class: RCE
- score: 0.726
- deterministic_evidence_score: 0.27
- surface: http://127.0.0.1:62821/ping
- parameter: None
- state: discovered

## Summary
RCE candidate from http_request: RCE:http://127.0.0.1:62821/ping

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017020259-2862e6](evidence/01_evi-20261017020259-2862e6.json) tool=http_request score=0.27