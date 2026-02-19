from __future__ import annotations

from pathlib import Path


def _load_yaml(path: Path) -> dict:
    data = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore
    except ImportError as exc:
        raise RuntimeError("pyyaml is required to load tools.yaml") from exc

    return yaml.safe_load(data) or {}


def load_tools_manifest() -> dict:
    return _load_yaml(Path(__file__).parent / "tools.yaml")


def load_scenarios_manifest() -> dict:
    path = Path(__file__).parent / "scenarios.yaml"
    if not path.exists():
        return {}
    return _load_yaml(path)
