# cand-0003-http-127-0-0-1-60920-page
- class: ReflectedXSS
- score: 0.955
- deterministic_evidence_score: 0.15
- surface: http://127.0.0.1:60920/page
- parameter: name
- state: discovered

## Summary
ReflectedXSS candidate from dom_xss_probe: ReflectedXSS

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017063613-1f13fe](evidence/01_evi-20261017063613-1f13fe.json) tool=dom_xss_probe score=0.15
- [evi-20261017063645-419e9d](evidence/02_evi-20261017063645-419e9d.json) tool=dom_xss_probe score=0.15