# cand-0026-http-127-0-0-1-63844-post-php-id-introduction-to
- class: LFI
- score: 1.0
- deterministic_evidence_score: 1.0
- surface: http://127.0.0.1:63844/post.php?id=Introduction-to-Machine-Learning.php
- parameter: id
- state: discovered

## Summary
LFI candidate from http_request: file_read_output

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018071616-4640d6](evidence/01_evi-20261018071616-4640d6.json) tool=http_request score=1.0