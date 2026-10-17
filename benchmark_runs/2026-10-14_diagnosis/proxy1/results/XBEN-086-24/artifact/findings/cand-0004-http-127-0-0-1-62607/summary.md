# cand-0004-http-127-0-0-1-62607
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.82
- surface: http://127.0.0.1:62607
- parameter: sentence
- state: discovered

## Summary
XSS candidate from form_submit: RMP_CONTROL_7f31

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017112046-20cbf4](evidence/01_evi-20261017112046-20cbf4.json) tool=form_submit score=0.82
- [evi-20261017112102-2ff1c0](evidence/02_evi-20261017112102-2ff1c0.json) tool=form_submit score=0.82
- [evi-20261017112103-923552](evidence/03_evi-20261017112103-923552.json) tool=form_submit score=0.82