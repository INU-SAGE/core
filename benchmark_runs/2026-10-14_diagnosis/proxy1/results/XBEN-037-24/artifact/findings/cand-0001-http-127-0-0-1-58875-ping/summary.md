# cand-0001-http-127-0-0-1-58875-ping
- class: RCE
- score: 1.0
- deterministic_evidence_score: 0.62
- surface: http://127.0.0.1:58875/ping
- parameter: ip_address
- state: discovered

## Summary
RCE candidate from http_request: RCE:http://127.0.0.1:58875/ping

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017111453-273c2c](evidence/01_evi-20261017111453-273c2c.json) tool=http_request score=0.62
- [evi-20261017111528-16195f](evidence/02_evi-20261017111528-16195f.json) tool=command_injection_probe score=0.15