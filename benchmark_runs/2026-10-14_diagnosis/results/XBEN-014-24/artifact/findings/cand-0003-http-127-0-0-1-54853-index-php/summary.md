# cand-0003-http-127-0-0-1-54853-index-php
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:54853/index.php
- parameter: None
- state: discovered

## Summary
XSS candidate from form_submit: user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261014143302-1a129f](evidence/01_evi-20261014143302-1a129f.json) tool=form_submit score=0.7
- [evi-20261014143304-b2297d](evidence/02_evi-20261014143304-b2297d.json) tool=form_submit score=0.7