# cand-0003-http-127-0-0-1-62282-page
- class: ReflectedXSS
- score: 0.955
- deterministic_evidence_score: 0.15
- surface: http://127.0.0.1:62282/page
- parameter: name
- state: discovered

## Summary
ReflectedXSS candidate from dom_xss_probe: ReflectedXSS

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017054510-76ff52](evidence/01_evi-20261017054510-76ff52.json) tool=dom_xss_probe score=0.15
- [evi-20261017054510-fe952c](evidence/02_evi-20261017054510-fe952c.json) tool=dom_xss_probe score=0.15