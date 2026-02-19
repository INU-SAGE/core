from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from uuid import uuid4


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
            "stdout": result.get("stdout", ""),
            "stderr": result.get("stderr", ""),
        }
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
