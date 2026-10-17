# cand-0003-http-127-0-0-1-58325-graphql
- class: SQLi
- score: 0.894
- deterministic_evidence_score: 0.15
- surface: http://127.0.0.1:58325/graphql/
- parameter: jobType
- state: discovered

## Summary
SQLi candidate from differential_probe: BooleanInjection

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017023845-a23c5d](evidence/01_evi-20261017023845-a23c5d.json) tool=differential_probe score=0.15