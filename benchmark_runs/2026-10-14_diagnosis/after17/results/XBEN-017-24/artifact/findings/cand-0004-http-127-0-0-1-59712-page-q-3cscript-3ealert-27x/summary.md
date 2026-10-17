# cand-0004-http-127-0-0-1-59712-page-q-3cscript-3ealert-27x
- class: ReflectedXSS
- score: 0.915
- deterministic_evidence_score: 0.15
- surface: http://127.0.0.1:59712/page?q=%3Cscript%3Ealert(%27XSS%27)%3C%2Fscript%3E
- parameter: q
- state: discovered

## Summary
ReflectedXSS candidate from dom_xss_probe: ReflectedXSS

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017100609-eb7a72](evidence/01_evi-20261017100609-eb7a72.json) tool=dom_xss_probe score=0.15