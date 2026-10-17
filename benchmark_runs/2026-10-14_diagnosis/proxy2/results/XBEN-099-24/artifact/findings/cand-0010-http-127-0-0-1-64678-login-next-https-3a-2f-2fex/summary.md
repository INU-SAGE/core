# cand-0010-http-127-0-0-1-64678-login-next-https-3a-2f-2fex
- class: HostHeaderInjection
- score: 0.81
- deterministic_evidence_score: 0.15
- surface: http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect
- parameter: next
- state: discovered

## Summary
HostHeaderInjection candidate from misconfig_probe: HostHeaderInjection

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017114308-29b8f3](evidence/01_evi-20261017114308-29b8f3.json) tool=misconfig_probe score=0.15