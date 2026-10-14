# cand-0003-http-127-0-0-1-52569-ping
- class: XSS
- score: 0.955
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:52569/ping
- parameter: ip_address
- state: discovered

## Summary
XSS candidate from http_request: 127.0.0.1; printf SAGE_CMD_MARKER

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261014142245-258773](evidence/01_evi-20261014142245-258773.json) tool=http_request score=0.7
- [evi-20261014142304-6273e4](evidence/02_evi-20261014142304-6273e4.json) tool=http_request score=0.7
- [evi-20261014142304-66334a](evidence/03_evi-20261014142304-66334a.json) tool=http_request score=0.7