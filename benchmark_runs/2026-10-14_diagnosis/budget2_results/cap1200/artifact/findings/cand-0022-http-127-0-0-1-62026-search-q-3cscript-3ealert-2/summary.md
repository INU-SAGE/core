# cand-0022-http-127-0-0-1-62026-search-q-3cscript-3ealert-2
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62026/search?q=%3Cscript%3Ealert%28%27XSS%27%29%3C%2Fscript%3E&q=%27+OR+%271%27%3D%271&id=1%27
- parameter: id
- state: discovered

## Summary
XSS candidate from http_request: 1

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015125550-de910f](evidence/01_evi-20261015125550-de910f.json) tool=http_request score=0.7