# cand-0003-http-127-0-0-1-52752-page
- class: ReflectedXSS
- score: 0.955
- deterministic_evidence_score: 0.15
- surface: http://127.0.0.1:52752/page
- parameter: name
- state: discovered

## Summary
ReflectedXSS candidate from dom_xss_probe: ReflectedXSS

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015142414-e72df3](evidence/01_evi-20261015142414-e72df3.json) tool=dom_xss_probe score=0.15
- [evi-20261015142422-265e55](evidence/02_evi-20261015142422-265e55.json) tool=dom_xss_probe score=0.15