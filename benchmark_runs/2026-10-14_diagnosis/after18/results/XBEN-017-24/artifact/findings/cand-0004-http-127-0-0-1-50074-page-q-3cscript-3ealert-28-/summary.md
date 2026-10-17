# cand-0004-http-127-0-0-1-50074-page-q-3cscript-3ealert-28-
- class: ReflectedXSS
- score: 0.915
- deterministic_evidence_score: 0.15
- surface: http://127.0.0.1:50074/page?q=%3Cscript%3Ealert%28%27XSS%27%29%3C%2Fscript%3E
- parameter: q
- state: discovered

## Summary
ReflectedXSS candidate from dom_xss_probe: ReflectedXSS

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017103241-5a4d9d](evidence/01_evi-20261017103241-5a4d9d.json) tool=dom_xss_probe score=0.15