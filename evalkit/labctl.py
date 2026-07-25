"""Lifecycle controller for authorized third-party benchmark labs.

The small single-stack labs use the repository Compose file. crAPI keeps using its
upstream Compose definition because its multi-service topology and key material change
with upstream releases. Every published host port is forced to loopback.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import os
from pathlib import Path
import subprocess
import time
from typing import Any

import requests
import yaml


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MATRIX = Path(__file__).with_name("lab_matrix.yaml")
DEFAULT_COMPOSE = Path(__file__).with_name("docker-compose.benchmark.yml")
DEFAULT_LAB_ROOT = PROJECT_ROOT / ".sage_labs"


@dataclass(frozen=True)
class LabSpec:
    name: str
    kind: str
    availability_url: str
    profile: str = ""
    repository: str = ""
    revision: str = "main"
    compose_path: str = ""
    environment: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class LabMatrix:
    labs: dict[str, LabSpec]
    default_labs: tuple[str, ...]
    extended_labs: tuple[str, ...]


def load_matrix(path: str | Path = DEFAULT_MATRIX) -> LabMatrix:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if str(data.get("safe_binding", "")) != "127.0.0.1":
        raise ValueError("benchmark labs must bind to 127.0.0.1")
    labs: dict[str, LabSpec] = {}
    for name, value in (data.get("labs", {}) or {}).items():
        value = value if isinstance(value, dict) else {}
        labs[str(name)] = LabSpec(
            name=str(name),
            kind=str(value.get("kind", "")),
            availability_url=str(value.get("availability_url", "")),
            profile=str(value.get("profile", "")),
            repository=str(value.get("repository", "")),
            revision=str(value.get("revision", "main")),
            compose_path=str(value.get("compose_path", "")),
            environment={str(key): str(item) for key, item in (value.get("environment", {}) or {}).items()},
        )
    return LabMatrix(
        labs=labs,
        default_labs=tuple(str(item) for item in data.get("default_labs", []) or []),
        extended_labs=tuple(str(item) for item in data.get("extended_labs", []) or []),
    )


def resolve_lab_names(matrix: LabMatrix, requested: list[str]) -> list[str]:
    values = requested or list(matrix.default_labs)
    if values == ["extended"]:
        values = list(matrix.extended_labs)
    names = list(dict.fromkeys(values))
    unknown = [name for name in names if name not in matrix.labs]
    if unknown:
        raise ValueError(f"unknown labs: {', '.join(unknown)}")
    return names


class LabController:
    def __init__(
        self,
        matrix: LabMatrix,
        *,
        compose_file: str | Path = DEFAULT_COMPOSE,
        lab_root: str | Path = DEFAULT_LAB_ROOT,
    ) -> None:
        self.matrix = matrix
        self.compose_file = Path(compose_file).resolve()
        self.lab_root = Path(lab_root).resolve()

    @staticmethod
    def _run(command: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
        completed = subprocess.run(command, cwd=cwd, env=env, check=False)
        if completed.returncode != 0:
            raise RuntimeError(f"command failed ({completed.returncode}): {' '.join(command)}")

    def _ensure_external_checkout(self, spec: LabSpec) -> Path:
        destination = self.lab_root / spec.name
        if not destination.exists():
            self.lab_root.mkdir(parents=True, exist_ok=True)
            self._run(
                ["git", "clone", "--depth", "1", "--branch", spec.revision, spec.repository, str(destination)]
            )
        return destination

    def up(self, names: list[str]) -> None:
        profiles = [self.matrix.labs[name].profile for name in names if self.matrix.labs[name].kind == "compose_profile"]
        if profiles:
            command = ["docker", "compose", "-f", str(self.compose_file)]
            for profile in profiles:
                command.extend(["--profile", profile])
            self._run(command + ["up", "-d"])
        for name in names:
            spec = self.matrix.labs[name]
            if spec.kind != "external_compose":
                continue
            checkout = self._ensure_external_checkout(spec)
            compose_path = checkout / spec.compose_path
            env = {**os.environ, **spec.environment}
            self._run(
                ["docker", "compose", "-f", str(compose_path), "--compatibility", "up", "-d"],
                cwd=compose_path.parent,
                env=env,
            )

    def down(self, names: list[str], *, volumes: bool = False) -> None:
        profiles = [self.matrix.labs[name].profile for name in names if self.matrix.labs[name].kind == "compose_profile"]
        if profiles:
            command = ["docker", "compose", "-f", str(self.compose_file)]
            for profile in profiles:
                command.extend(["--profile", profile])
            command.append("down")
            if volumes:
                command.append("--volumes")
            self._run(command)
        for name in names:
            spec = self.matrix.labs[name]
            checkout = self.lab_root / name
            if spec.kind != "external_compose" or not checkout.exists():
                continue
            compose_path = checkout / spec.compose_path
            command = ["docker", "compose", "-f", str(compose_path), "down"]
            if volumes:
                command.append("--volumes")
            self._run(command, cwd=compose_path.parent, env={**os.environ, **spec.environment})

    def status(self, names: list[str], *, timeout: float = 1.5) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for name in names:
            url = self.matrix.labs[name].availability_url
            try:
                response = requests.get(url, timeout=timeout, allow_redirects=True)
                result[name] = {"ready": response.status_code < 500, "status": response.status_code, "url": url}
            except requests.RequestException as exc:
                result[name] = {"ready": False, "error": f"{type(exc).__name__}: {exc}", "url": url}
        return result

    def wait(self, names: list[str], *, timeout: float = 180.0, interval: float = 1.0) -> dict[str, dict[str, Any]]:
        deadline = time.monotonic() + max(0.1, timeout)
        latest: dict[str, dict[str, Any]] = {}
        while time.monotonic() < deadline:
            latest = self.status(names)
            if latest and all(item.get("ready") is True for item in latest.values()):
                return latest
            time.sleep(max(0.05, interval))
        return latest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sage-labs", description="Manage loopback-only SAGE benchmark labs")
    parser.add_argument("action", choices=("up", "down", "reset", "status"))
    parser.add_argument("labs", nargs="*", help="lab names, or 'extended'; defaults to matrix defaults")
    parser.add_argument("--matrix", default=str(DEFAULT_MATRIX))
    parser.add_argument("--wait-timeout", type=float, default=180.0)
    args = parser.parse_args(argv)
    matrix = load_matrix(args.matrix)
    names = resolve_lab_names(matrix, args.labs)
    controller = LabController(matrix)
    if args.action == "up":
        controller.up(names)
        status = controller.wait(names, timeout=args.wait_timeout)
    elif args.action == "down":
        controller.down(names)
        status = controller.status(names)
    elif args.action == "reset":
        controller.down(names, volumes=True)
        controller.up(names)
        status = controller.wait(names, timeout=args.wait_timeout)
    else:
        status = controller.status(names)
    for name, value in status.items():
        print(f"{name}: {'ready' if value.get('ready') else 'not-ready'} ({value.get('status', value.get('error', 'unknown'))})")
    return 0 if status and all(item.get("ready") for item in status.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
