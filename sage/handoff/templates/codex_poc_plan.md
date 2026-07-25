---
handoff_type: poc_plan
id: {{ id }}
finding_id: {{ finding_id }}
stage: poc_planning
created_by: codex
based_on_validation: {{ based_on_validation }}
scope_status: {{ scope_status }}
approval_status: {{ approval_status }}
risk: {{ risk }}
vuln_class: {{ vuln_class }}
proof_strategy: {{ proof_strategy }}
execution_tool: {{ execution_tool }}
---

# PoC Plan: {{ title }}

## 1. Objective

{{ objective }}

## 2. Preconditions

- Target: {{ target }}
- Environment: {{ environment }}
- Auth context: {{ auth_context }}
- Test account: {{ test_account }}
- Required role: {{ required_role }}
- Version: {{ version }}
- Feature flag/config: {{ feature_flag_or_config }}

## 3. Baseline Request

```http
{{ baseline_request }}
```

Expected baseline:

```text
{{ expected_baseline }}
```

## 4. Test Request

```http
{{ test_request }}
```

Marker:

```text
{{ marker }}
```

## 5. Proof Strategy

- Vulnerability class: {{ vuln_class }}
- Strategy: {{ proof_strategy }}
- Execution tool: {{ execution_tool }}

## 6. Reproduction Commands

```bash
{{ reproduction_commands }}
```

## 7. Evidence to Collect

{{ evidence_to_collect }}

## 8. Safety Guardrails

{{ safety_guardrails }}

## 9. Success Criteria

{{ success_criteria }}

## 10. Failure Criteria

{{ failure_criteria }}
