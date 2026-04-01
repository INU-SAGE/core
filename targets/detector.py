from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse


@dataclass(frozen=True)
class TargetSpec:
    original: str
    kind: str
    normalized: str


def detect_target_spec(target: str) -> TargetSpec:
    raw = (target or "").strip()
    path = Path(raw).expanduser()
    if raw and path.exists():
        resolved = str(path.resolve())
        if path.is_dir():
            return TargetSpec(original=raw, kind="repo", normalized=resolved)
        return TargetSpec(original=raw, kind="file", normalized=resolved)

    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    if parsed.scheme in {"http", "https"} and (parsed.netloc or parsed.path):
        if "://" in raw:
            return TargetSpec(original=raw, kind="web", normalized=raw)
        return TargetSpec(original=raw, kind="web", normalized=f"http://{raw}")

    return TargetSpec(original=raw, kind="unknown", normalized=raw)
