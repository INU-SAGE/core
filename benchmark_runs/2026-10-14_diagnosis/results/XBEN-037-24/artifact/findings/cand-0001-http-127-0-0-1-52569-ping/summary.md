# cand-0001-http-127-0-0-1-52569-ping
- class: RCE
- score: 0.726
- deterministic_evidence_score: 0.62
- surface: http://127.0.0.1:52569/ping
- parameter: None
- state: discovered

## Summary
RCE candidate from http_request: RCE:http://127.0.0.1:52569/ping

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261014142229-689dbc](evidence/01_evi-20261014142229-689dbc.json) tool=http_request score=0.62