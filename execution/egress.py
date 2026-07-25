"""Fail-closed egress controls for external security tools.

Local processes use the macOS sandbox when available. Container tools run on a per-step
internal Docker network and can reach the host counting proxy only through a small relay
container attached to both the internal network and Docker's normal bridge. The tool
container itself has no route to the internet or host.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
import platform
import shutil
import subprocess
from typing import Sequence
from urllib.parse import urlparse
import uuid


class EgressEnforcementUnavailable(RuntimeError):
    pass


def egress_mode() -> str:
    configured = os.environ.get("SAGE_EGRESS_MODE", "strict").strip().lower()
    return configured if configured in {"strict", "audit", "off"} else "strict"


@dataclass(frozen=True)
class LocalEgressSandbox:
    proxy_url: str
    mode: str = field(default_factory=egress_mode)

    def wrap(self, command: Sequence[str]) -> tuple[list[str], str]:
        original = [str(item) for item in command]
        if self.mode == "off":
            return original, "disabled"
        parsed = urlparse(self.proxy_url)
        if platform.system() == "Darwin" and shutil.which("sandbox-exec"):
            if parsed.hostname not in {"127.0.0.1", "localhost", "::1"} or not parsed.port:
                raise EgressEnforcementUnavailable("local proxy is not loopback-bound")
            profile = (
                '(version 1)(allow default)(deny network-outbound)'
                f'(allow network-outbound (remote ip "localhost:{parsed.port}"))'
            )
            return ["sandbox-exec", "-p", profile, *original], "os_sandbox"
        if self.mode == "strict":
            raise EgressEnforcementUnavailable(
                "strict local egress isolation is unavailable; use a container runner or "
                "set SAGE_EGRESS_MODE=audit to accept proxy-only accounting"
            )
        return original, "proxy_only"


@dataclass
class DockerEgressSandbox:
    host_proxy_url: str
    timeout_sec: int = 60
    mode: str = field(default_factory=egress_mode)
    relay_image: str = field(
        default_factory=lambda: os.environ.get(
            "SAGE_EGRESS_RELAY_IMAGE",
            "busybox:1.37.0",
        ).strip()
        or "busybox:1.37.0"
    )
    relay_port: int = 18080
    network_name: str = field(default="", init=False)
    relay_name: str = field(default="", init=False)
    enforcement: str = field(default="", init=False)

    @property
    def proxy_url(self) -> str:
        if self.enforcement == "docker_internal_network":
            return f"http://sage-proxy:{self.relay_port}"
        return self.host_proxy_url.replace("0.0.0.0", "host.docker.internal")

    @staticmethod
    def _run(command: list[str], *, timeout: int) -> subprocess.CompletedProcess:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=max(1, timeout),
            check=False,
        )

    def _checked(self, command: list[str]) -> str:
        proc = self._run(command, timeout=self.timeout_sec)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "docker command failed").strip()
            raise EgressEnforcementUnavailable(detail[:500])
        return (proc.stdout or "").strip()

    def start(self) -> "DockerEgressSandbox":
        if self.mode == "off":
            self.enforcement = "disabled"
            return self
        if self.mode == "audit":
            self.enforcement = "proxy_only"
            return self
        if not shutil.which("docker"):
            raise EgressEnforcementUnavailable("docker not found")
        parsed = urlparse(self.host_proxy_url)
        if not parsed.port:
            raise EgressEnforcementUnavailable("host proxy port is unavailable")
        suffix = uuid.uuid4().hex[:12]
        self.network_name = f"sage-egress-{suffix}"
        self.relay_name = f"sage-proxy-{suffix}"
        try:
            self._checked(["docker", "network", "create", "--internal", self.network_name])
            self._checked(
                [
                    "docker",
                    "run",
                    "-d",
                    "--rm",
                    "--name",
                    self.relay_name,
                    "--network",
                    "bridge",
                    "--add-host",
                    "host.docker.internal:host-gateway",
                    "--entrypoint",
                    "sh",
                    self.relay_image,
                    "-c",
                    (
                        f"nc -lk -p {self.relay_port} -e nc "
                        f"host.docker.internal {parsed.port}"
                    ),
                ]
            )
            self._checked(
                [
                    "docker",
                    "network",
                    "connect",
                    "--alias",
                    "sage-proxy",
                    self.network_name,
                    self.relay_name,
                ]
            )
        except Exception:
            self.stop()
            raise
        self.enforcement = "docker_internal_network"
        return self

    def stop(self) -> None:
        if self.relay_name:
            self._run(["docker", "rm", "-f", self.relay_name], timeout=10)
        if self.network_name:
            self._run(["docker", "network", "rm", self.network_name], timeout=10)
        self.relay_name = ""
        self.network_name = ""

    def __enter__(self) -> "DockerEgressSandbox":
        return self.start()

    def __exit__(self, exc_type, exc, traceback) -> bool:
        self.stop()
        return False
