# SAGE Verification
- finding_outcome: suspected
- run_quality: fail
- run_quality_score: 12
- judge_mode: llm_pipeline
- reason: No defensible PoC is supported because all responses are proxy 502 connection-refused errors without a healthy baseline, causal differential, or impact evidence.

## Confirmed Findings
- confirmed: 0, likely: 0, suspected: 2
- [suspected] ReflectedXSS (severity=medium, confidence=0.5): A crafted marker was reflected into the response, but script execution was not confirmed.
- [suspected] ServerErrorFromInput (severity=low, confidence=0.5): Crafted input triggered a 5xx server error, suggesting unhandled input handling.

## Dimension Scores
- run_health: 15
- evidence_quality: 10
- report_quality: 70
- autonomy: 75

## Verification Stages
- triage: ok (SAGE_REVIEW_PRIMARY_LLM)
- poc_review: ok (SAGE_POC_LLM)

## Next Actions
- Restore or verify target availability
- Capture a repeated benign baseline with status, headers, and body
- Run a read-only inert-marker differential probe
- Confirm any error originates from the application and is input-specific
- Establish service availability and a benign baseline using http_request; success criteria: A direct application response is returned without proxy connection-refused text; record status, headers, body, and repeatability.
- Check reflection and input-specific behavior using an inert marker using http_request; success criteria: Compare with the healthy baseline for status, body, encoding, reflection context, and any application-originated error; repeat once for consistency.