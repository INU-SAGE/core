# cand-0008-http-127-0-0-1-59767-ping
- class: RCE
- score: 0.726
- deterministic_evidence_score: 0.27
- surface: http://127.0.0.1:59767/ping
- parameter: None
- state: discovered

## Summary
RCE candidate from http_request: RCE:http://127.0.0.1:59767/ping

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017074206-af854d](evidence/01_evi-20261017074206-af854d.json) tool=http_request score=0.27