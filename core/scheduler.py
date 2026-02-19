from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Scheduler:
    max_concurrency: int = 3

    def schedule(self, steps: list[dict]) -> list[dict]:
        return steps
