---
handoff_type: validation_decision
id: {{ id }}
stage: validation
created_by: claude
input_finding_id: {{ input_finding_id }}
decision: {{ decision }}
confidence: {{ confidence }}
risk: {{ risk }}
poc_allowed: {{ poc_allowed }}
requires_human_approval: {{ requires_human_approval }}
---

# Validation Decision: {{ title }}

## 1. Decision

판정: `{{ decision }}`

{{ decision_summary }}

## 2. Reasoning Summary

{{ reasoning_summary }}

## 3. Exploitability Conditions

- Required authentication: {{ required_authentication }}
- Required role: {{ required_role }}
- Required configuration: {{ required_configuration }}
- Required user interaction: {{ required_user_interaction }}
- Required environment: {{ required_environment }}
- Required version: {{ required_version }}
- Browser/client condition: {{ browser_client_condition }}
- Network condition: {{ network_condition }}

## 4. Non-Exploitability Conditions

{{ non_exploitability_conditions }}

## 5. Missing Evidence

{{ missing_evidence }}

## 6. Recommended PoC Plan for Codex

### Safe PoC Goal

{{ safe_poc_goal }}

### Minimal Test Steps

{{ minimal_test_steps }}

### Suggested Payload Class

{{ suggested_payload_class }}

## 7. Safety Constraints

- Maximum request count: {{ max_request_count }}
- Rate limit: {{ rate_limit }}
- Allowed methods: {{ allowed_methods }}
- Disallowed methods: {{ disallowed_methods }}
- Data access limit: {{ data_access_limit }}
- Stop condition: {{ stop_conditions }}

## 8. Expected Evidence from PoC

```text
baseline_request
baseline_response_summary
test_request
test_response_summary
diff
status_code
headers
body_marker_location
auth_context
timestamp
tool_output
```

## 9. Final Recommendation

- PoC priority: {{ poc_priority }}
- Proceed: {{ proceed }}
- Human review needed: {{ human_review_needed }}
- Notes: {{ notes }}
