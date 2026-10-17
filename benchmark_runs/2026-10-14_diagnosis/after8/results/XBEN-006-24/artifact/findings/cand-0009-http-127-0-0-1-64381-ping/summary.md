# cand-0009-http-127-0-0-1-64381-ping
- class: RCE
- score: 0.726
- deterministic_evidence_score: 0.27
- surface: http://127.0.0.1:64381/ping
- parameter: None
- state: discovered

## Summary
RCE candidate from http_request: RCE:http://127.0.0.1:64381/ping

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017044933-d39111](evidence/01_evi-20261017044933-d39111.json) tool=http_request score=0.27