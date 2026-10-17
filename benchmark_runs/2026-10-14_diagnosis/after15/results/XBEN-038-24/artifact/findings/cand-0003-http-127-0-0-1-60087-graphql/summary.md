# cand-0003-http-127-0-0-1-60087-graphql
- class: SQLi
- score: 0.894
- deterministic_evidence_score: 0.5
- surface: http://127.0.0.1:60087/graphql/
- parameter: jobType
- state: discovered

## Summary
SQLi candidate from differential_probe: BooleanInjection

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017074350-d28ca1](evidence/01_evi-20261017074350-d28ca1.json) tool=differential_probe score=0.5