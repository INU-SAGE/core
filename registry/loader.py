from __future__ import annotations

from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=None)
def _load_yaml_cached(path_str: str, mtime_ns: int) -> dict:
    """Parse a YAML file, memoized by (path, modification time).

    The registry manifests (``tools.yaml``, ``scenarios.yaml``) are static during a run but
    were previously re-read and re-parsed on every call — including ``self_correct``, which
    runs after each executed step. Keying the cache on the file's ``mtime_ns`` keeps results
    fresh if the file is edited between calls while avoiding repeated disk reads and YAML
    parsing on the hot path. Returned dicts must be treated as read-only (callers share the
    cached instance).
    """
    try:
        import yaml  # type: ignore
    except ImportError as exc:
        raise RuntimeError("pyyaml is required to load tools.yaml") from exc

    data = Path(path_str).read_text(encoding="utf-8")
    return yaml.safe_load(data) or {}


def _load_yaml(path: Path) -> dict:
    try:
        mtime_ns = path.stat().st_mtime_ns
    except OSError:
        mtime_ns = 0
    return _load_yaml_cached(str(path), mtime_ns)


def load_tools_manifest() -> dict:
    return _load_yaml(Path(__file__).parent / "tools.yaml")


def load_scenarios_manifest() -> dict:
    path = Path(__file__).parent / "scenarios.yaml"
    if not path.exists():
        return {}
    return _load_yaml(path)
