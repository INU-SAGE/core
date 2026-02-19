from __future__ import annotations

from pathlib import Path


def load_tools_manifest() -> dict:
    path = Path(__file__).parent / "tools.yaml"
    data = path.read_text(encoding="utf-8")

    try:
        import yaml  # type: ignore
    except ImportError as exc:
        raise RuntimeError("pyyaml is required to load tools.yaml") from exc

    return yaml.safe_load(data) or {}
