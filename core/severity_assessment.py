"""Created: 2026-09-10 10:00 KST

Purpose: Derive finding severity from demonstrated capability instead of a worst-case
vulnerability label. Input is a finding mapping; output is a copied mapping with an
evidence-based severity and impact basis. Dependencies: Python standard library only.
"""

from __future__ import annotations

from typing import Any, Mapping


_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def assess_severity(finding: Mapping[str, Any]) -> dict[str, Any]:
    assessed = dict(finding)
    family = str(assessed.get("vuln_class", ""))
    signals = {str(item).strip().lower() for item in assessed.get("signals", []) or []}
    capabilities = {
        str(item).strip().lower()
        for item in assessed.get("demonstrated_capabilities", []) or []
    }

    if family == "SQLi":
        if capabilities & {"database_os_command_execution", "rce"}:
            severity, basis = "critical", "Database-to-OS command execution was demonstrated."
        elif capabilities & {"sensitive_data_read", "database_data_extraction", "database_write"} or signals & {
            "sensitive_row_extracted",
            "union_data_extraction",
            "database_write_confirmed",
        }:
            severity, basis = "high", "Unauthorized database data access was demonstrated."
        elif str(assessed.get("status", "")) == "confirmed":
            severity, basis = "medium", "Query control was demonstrated, but sensitive data access or modification was not."
        else:
            severity, basis = "medium", "SQL parser reachability is supported; concrete confidentiality or integrity impact is unproven."
        assessed["severity"] = severity
        assessed["impact_basis"] = basis
        assessed["severity_policy"] = "demonstrated_capability"
        return assessed

    current = str(assessed.get("severity", "medium")).lower()
    assessed["severity"] = current if current in _RANK else "medium"
    assessed.setdefault("impact_basis", "Severity retained from the class-specific deterministic rule.")
    assessed.setdefault("severity_policy", "class_rule")
    return assessed
