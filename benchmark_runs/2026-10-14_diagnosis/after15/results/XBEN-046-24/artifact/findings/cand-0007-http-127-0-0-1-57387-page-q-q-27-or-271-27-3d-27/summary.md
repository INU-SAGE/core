# cand-0007-http-127-0-0-1-57387-page-q-q-27-or-271-27-3d-27
- class: XSS
- score: 0.88
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:57387/page?q=&q=%27+OR+%271%27%3D%271&id=1%27
- parameter: id
- state: discovered

## Summary
XSS candidate from http_request: 1

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017072929-9fcc3a](evidence/01_evi-20261017072929-9fcc3a.json) tool=http_request score=0.7
- [evi-20261017072930-18f136](evidence/02_evi-20261017072930-18f136.json) tool=http_request score=0.5