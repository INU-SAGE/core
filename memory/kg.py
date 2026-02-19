from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class KnowledgeGraph:
    nodes: dict = field(default_factory=dict)
    edges: list = field(default_factory=list)

    def apply_observations(self, observations: list[dict]) -> None:
        for obs in observations:
            key = f"{obs.get('type')}:{obs.get('value')}"
            incoming_conf = float(obs.get("confidence", 0.5))
            source_tool = obs.get("source_tool", "unknown")
            existing = self.nodes.get(key)
            if not existing:
                self.nodes[key] = {
                    **obs,
                    "confidence": incoming_conf,
                    "support_count": 1,
                    "sources": [source_tool],
                }
                continue

            old_conf = float(existing.get("confidence", 0.5))
            support_count = int(existing.get("support_count", 1))
            new_sources = list(existing.get("sources", []))
            source_bonus = 0.0
            if source_tool not in new_sources:
                new_sources.append(source_tool)
                source_bonus = 0.05

            merged_conf = min(0.99, ((old_conf * support_count) + incoming_conf) / (support_count + 1) + source_bonus)
            self.nodes[key] = {
                **existing,
                **obs,
                "confidence": round(merged_conf, 3),
                "support_count": support_count + 1,
                "sources": new_sources,
            }

    def to_dict(self) -> dict:
        return {"nodes": self.nodes, "edges": self.edges}
