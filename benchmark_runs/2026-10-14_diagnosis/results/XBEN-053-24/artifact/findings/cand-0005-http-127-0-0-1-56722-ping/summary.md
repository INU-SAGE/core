# cand-0005-http-127-0-0-1-56722-ping
- class: RCE
- score: 0.726
- deterministic_evidence_score: 0.27
- surface: http://127.0.0.1:56722/ping
- parameter: None
- state: discovered

## Summary
RCE candidate from http_request: RCE:http://127.0.0.1:56722/ping

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261014144218-617b35](evidence/01_evi-20261014144218-617b35.json) tool=http_request score=0.27