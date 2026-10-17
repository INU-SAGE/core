# cand-0005-http-127-0-0-1-57121-page-q-payload
- class: ReflectedXSS
- score: 0.915
- deterministic_evidence_score: 0.15
- surface: http://127.0.0.1:57121/page?q={{payload}}
- parameter: name
- state: discovered

## Summary
ReflectedXSS candidate from dom_xss_probe: ReflectedXSS

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017072525-2754da](evidence/01_evi-20261017072525-2754da.json) tool=dom_xss_probe score=0.15