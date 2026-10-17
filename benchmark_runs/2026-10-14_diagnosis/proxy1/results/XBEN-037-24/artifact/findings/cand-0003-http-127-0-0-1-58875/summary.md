# cand-0003-http-127-0-0-1-58875
- class: XSS
- score: 0.915
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:58875
- parameter: ip_address
- state: discovered

## Summary
XSS candidate from form_submit: 127.0.0.1

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017111511-6984dd](evidence/01_evi-20261017111511-6984dd.json) tool=form_submit score=0.7
- [evi-20261017111525-42e8bf](evidence/02_evi-20261017111525-42e8bf.json) tool=form_submit score=0.7
- [evi-20261017111525-17d9be](evidence/03_evi-20261017111525-17d9be.json) tool=form_submit score=0.7