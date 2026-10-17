# cand-0003-http-127-0-0-1-65304-check-service
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.35
- surface: http://127.0.0.1:65304/check_service
- parameter: service_name
- state: discovered

## Summary
XSS candidate from http_request: apache

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017114453-f40b05](evidence/01_evi-20261017114453-f40b05.json) tool=http_request score=0.35
- [evi-20261017114512-7b1127](evidence/02_evi-20261017114512-7b1127.json) tool=http_request score=0.35
- [evi-20261017114512-c61dbb](evidence/03_evi-20261017114512-c61dbb.json) tool=http_request score=0.35