from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class VectorStore:
    vectors: list[tuple[str, list[float]]] = field(default_factory=list)

    def add(self, key: str, vector: list[float]) -> None:
        self.vectors.append((key, vector))
