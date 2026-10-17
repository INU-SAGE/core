# cand-0008-http-127-0-0-1-64301-ping
- class: RCE
- score: 0.726
- deterministic_evidence_score: 0.27
- surface: http://127.0.0.1:64301/ping
- parameter: None
- state: discovered

## Summary
RCE candidate from http_request: RCE:http://127.0.0.1:64301/ping

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017080630-b0782d](evidence/01_evi-20261017080630-b0782d.json) tool=http_request score=0.27