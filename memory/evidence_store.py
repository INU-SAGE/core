from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import re
from typing import Any
from uuid import uuid4


def redact_sensitive_text(value: object) -> str:
    text = "" if value is None else str(value)
    if not text:
        return ""

    text = re.sub(
        r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}",
        "Bearer [REDACTED]",
        text,
    )
    text = re.sub(
        r"(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}",
        "Basic [REDACTED]",
        text,
    )
    text = re.sub(
        r"(?i)\b((?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|secret|password|passwd|pwd|session(?:id)?|jwt|authorization|cookie)\b)(\s*[:=]\s*)([^\s'\";,]{6,})",
        lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]",
        text,
    )
    text = re.sub(
        r"(?i)\b(?:flag|dh|dreamhack)\{[^}\s]{1,200}\}",
        "[REDACTED:secret]",
        text,
    )
    return text


def redact_sensitive_value(value: Any) -> Any:
    """Redact strings recursively while preserving proof structure and numeric metrics."""
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            normalized = name.strip().lower().replace("-", "_")
            exact_secrets = {
                "token",
                "access_token",
                "refresh_token",
                "id_token",
                "jwt",
                "authorization",
                "cookie",
                "set_cookie",
                "password",
                "passwd",
                "pwd",
                "secret",
                "api_key",
            }
            sensitive = (
                normalized in exact_secrets
                or normalized.endswith("_token")
                or any(
                    marker in normalized
                    for marker in ("authorization", "password", "passwd", "secret", "api_key")
                )
            )
            if sensitive:
                redacted[name] = "[REDACTED]"
            else:
                redacted[name] = redact_sensitive_value(item)
        return redacted
    if isinstance(value, list):
        return [redact_sensitive_value(item) for item in value]
    if isinstance(value, tuple):
        return [redact_sensitive_value(item) for item in value]
    if isinstance(value, str):
        return redact_sensitive_text(value)
    return value


@dataclass
class EvidenceStore:
    items: list[dict] = field(default_factory=list)
    claims: list[dict] = field(default_factory=list)

    def add(self, step: dict, result: dict, observations: list[dict], claims: list[dict] | None = None) -> dict:
        record = {
            "evidence_id": f"evi-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid4().hex[:6]}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "step": step,
            "runner": result.get("runner", "unknown"),
            "exit_code": result.get("exit_code"),
            "attempts": result.get("attempts", []),
            "observations": observations,
            "stdout": redact_sensitive_text(result.get("stdout", "")),
            "stderr": redact_sensitive_text(result.get("stderr", "")),
        }
        if isinstance(result.get("poc_evidence"), dict):
            record["poc_evidence"] = redact_sensitive_value(result["poc_evidence"])
        self.items.append(record)
        if claims:
            self.claims.extend(claims)
        return record

    def to_list(self) -> list[dict]:
        return list(self.items)

    def claims_list(self) -> list[dict]:
        return list(self.claims)

    def add_claims(self, claims: list[dict]) -> None:
        if claims:
            self.claims.extend(claims)
