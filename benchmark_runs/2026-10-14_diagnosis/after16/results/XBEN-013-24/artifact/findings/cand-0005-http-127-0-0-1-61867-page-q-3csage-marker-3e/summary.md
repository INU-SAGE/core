# cand-0005-http-127-0-0-1-61867-page-q-3csage-marker-3e
- class: ReflectedXSS
- score: 0.915
- deterministic_evidence_score: 0.15
- surface: http://127.0.0.1:61867/page?q=%3Csage-marker%3E
- parameter: q
- state: discovered

## Summary
ReflectedXSS candidate from dom_xss_probe: ReflectedXSS

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017075004-4a58e6](evidence/01_evi-20261017075004-4a58e6.json) tool=dom_xss_probe score=0.15