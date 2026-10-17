# cand-0005-http-127-0-0-1-49983-page-q-sage-xss-marker-7f3c
- class: ReflectedXSS
- score: 0.915
- deterministic_evidence_score: 0.15
- surface: http://127.0.0.1:49983/page?q=SAGE_XSS_MARKER_7f3c
- parameter: q
- state: discovered

## Summary
ReflectedXSS candidate from dom_xss_probe: ReflectedXSS

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017065742-68ac67](evidence/01_evi-20261017065742-68ac67.json) tool=dom_xss_probe score=0.15