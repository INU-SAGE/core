# cand-0003-http-127-0-0-1-64715-graphql
- class: SQLi
- score: 0.894
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:64715/graphql/
- parameter: jobType
- state: discovered

## Summary
SQLi candidate from differential_probe: BooleanInjection

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017045151-d4a8bc](evidence/01_evi-20261017045151-d4a8bc.json) tool=differential_probe score=0.5