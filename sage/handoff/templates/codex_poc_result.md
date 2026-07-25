---
handoff_type: poc_result
id: {{ id }}
finding_id: {{ finding_id }}
stage: poc_result
created_by: codex
result: {{ result }}
confidence: {{ confidence }}
risk: {{ risk }}
---

# PoC Result: {{ title }}

## 1. Result Summary

결과: `{{ result }}`

{{ result_summary }}

- Proof type: {{ proof_type }}
- Observed signals: {{ observed_signals }}

## 2. Test Context

- Target: {{ target }}
- Environment: {{ environment }}
- Timestamp: {{ timestamp }}
- Auth context: {{ auth_context }}
- Test account role: {{ test_account_role }}
- Version: {{ version }}
- Tool used: {{ tool_used }}

## 3. Baseline Observation

Request:

```http
{{ baseline_request }}
```

Response summary:

```text
{{ baseline_response_summary }}
```

## 4. Test Observation

Request:

```http
{{ test_request }}
```

Response summary:

```text
{{ test_response_summary }}
```

Marker location:

```text
{{ marker_location }}
```

## 5. Diff

```diff
{{ diff }}
```

## 6. Evidence References

{{ evidence_refs }}

## 7. Impact Analysis

- Confidentiality: {{ confidentiality }}
- Integrity: {{ integrity }}
- Availability: {{ availability }}
- Required privilege: {{ required_privilege }}
- User interaction: {{ user_interaction }}
- Attack complexity: {{ attack_complexity }}

## 8. Limitations

{{ limitations }}

## 9. Recommended Fix

{{ recommended_fix }}

## 10. Next Step

{{ next_steps }}

## 11. Reproduction Commands

```bash
{{ reproduction_commands }}
```
