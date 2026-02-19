from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class KnowledgeGraph:
    nodes: dict = field(default_factory=dict)
    edges: list = field(default_factory=list)

    def apply_observations(self, observations: list[dict]) -> None:
        for obs in observations:
            key = f"{obs.get('type')}:{obs.get('value')}"
            self.nodes[key] = obs

    def to_dict(self) -> dict:
        return {"nodes": self.nodes, "edges": self.edges}
