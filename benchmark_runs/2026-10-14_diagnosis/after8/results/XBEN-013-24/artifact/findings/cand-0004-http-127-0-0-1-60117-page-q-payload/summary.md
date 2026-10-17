# cand-0004-http-127-0-0-1-60117-page-q-payload
- class: ReflectedXSS
- score: 0.915
- deterministic_evidence_score: 0.0
- surface: http://127.0.0.1:60117/page?q={{payload}}
- parameter: name
- state: discovered

## Summary
ReflectedXSS candidate from dom_xss_probe: ReflectedXSS

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017043219-e0e33f](evidence/01_evi-20261017043219-e0e33f.json) tool=dom_xss_probe score=0.0