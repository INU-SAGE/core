# cand-0003-http-127-0-0-1-59616-index-php
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:59616/index.php
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: admin

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015143738-fd4350](evidence/01_evi-20261015143738-fd4350.json) tool=form_submit score=0.7
- [evi-20261015143739-540d3e](evidence/02_evi-20261015143739-540d3e.json) tool=form_submit score=0.7
- [evi-20261015143740-be16be](evidence/03_evi-20261015143740-be16be.json) tool=form_submit score=0.7