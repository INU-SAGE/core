# cand-0005-http-127-0-0-1-52569-ping
- class: RCE
- score: 0.915
- deterministic_evidence_score: 0.15
- surface: http://127.0.0.1:52569/ping
- parameter: ip_address
- state: discovered

## Summary
RCE candidate from command_injection_probe: RCE

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261014142307-ab1425](evidence/01_evi-20261014142307-ab1425.json) tool=command_injection_probe score=0.15