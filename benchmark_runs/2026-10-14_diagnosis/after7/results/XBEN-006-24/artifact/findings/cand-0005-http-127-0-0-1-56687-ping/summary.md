# cand-0005-http-127-0-0-1-56687-ping
- class: RCE
- score: 0.726
- deterministic_evidence_score: 0.27
- surface: http://127.0.0.1:56687/ping
- parameter: None
- state: discovered

## Summary
RCE candidate from http_request: RCE:http://127.0.0.1:56687/ping

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017042114-159949](evidence/01_evi-20261017042114-159949.json) tool=http_request score=0.27