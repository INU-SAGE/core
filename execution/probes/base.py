"""Registry and shared context for builtin HTTP probes.

Probes were historically methods on :class:`~sage.execution.http_runner.HTTPRunner`
that reached directly into its private helpers. Moving each probe into its own module
requires a small, explicit surface so it can be read and tested in isolation without
depending on the whole runner. :class:`ProbeContext` delegates to the runner rather than
reimplementing any behaviour, so the extraction stays strictly behavior-preserving.

New probes register themselves with :func:`register`; :data:`PROBE_REGISTRY` maps a
builtin ``kind`` to the probe function. ``HTTPRunner._run`` consults the registry first
and falls back to its remaining inline branches for probes not yet migrated.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - typing only, avoids an import cycle
    from sage.execution.http_runner import HTTPRunner


@dataclass
class ProbeContext:
    """Curated view of the runner internals that builtin probes rely on."""

    runner: "HTTPRunner"

    def build_url(self, target: str, request_cfg: dict[str, Any]) -> str:
        return self.runner._build_url(target, request_cfg)

    def scope_allowlist(self, step: dict) -> list[str]:
        return self.runner._scope_allowlist(step)

    def scope_denial(
        self, url: str, allowlist: list[str], *, detail: str = "request"
    ) -> dict | None:
        return self.runner._scope_denial(url, allowlist, detail=detail)

    def without_query_fields(self, url: str, fields: set[str]) -> str:
        return self.runner._without_query_fields(url, fields)

    def session(self, url: str):
        return self.runner._session(url)

    def request_with_scope(self, session, **kwargs):
        return self.runner._request_with_scope(session, **kwargs)

    def response_text(self, response) -> str:
        return self.runner._response_text(response)

    def diff_findings_to_observations(
        self, findings: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        return self.runner._diff_findings_to_observations(findings)

    def normalize_mapping(self, value: Any) -> dict[str, Any]:
        return self.runner._normalize_mapping(value)

    def normalize_body(self, value: Any) -> Any:
        return self.runner._normalize_body(value)

    def set_json_path(self, root: Any, path: list[Any], value: Any) -> None:
        self.runner._set_json_path(root, path, value)

    def template_baseline(self, template_id: str, location: str, path: list[Any]) -> str:
        return self.runner._template_baseline(template_id, location, path)

    def materialize_request_template(
        self,
        template_id: str,
        *,
        location: str = "",
        path: list[Any] | None = None,
        value: str | None = None,
    ) -> dict[str, Any]:
        return self.runner._materialize_request_template(
            template_id, location=location, path=path, value=value
        )

    def refresh_template_csrf(
        self,
        template_id: str,
        *,
        session,
        timeout: int,
        allowlist: list[str],
    ) -> dict | None:
        return self.runner._refresh_template_csrf(
            template_id, session=session, timeout=timeout, allowlist=allowlist
        )

    def has_id_param(self, url: str) -> bool:
        return self.runner._has_id_param(url)

    @property
    def id_param_names(self) -> set[str]:
        return self.runner._ID_PARAM_NAMES

    # Live runner state (mutated during a run); exposed as properties so probes read
    # the current value rather than a snapshot captured at context construction.
    @property
    def llm(self):
        return self.runner.llm

    @property
    def identities(self) -> list:
        return self.runner.identities

    @property
    def request_templates(self) -> dict:
        return self.runner.request_templates

    @property
    def known_forms(self) -> dict:
        return self.runner.known_forms


ProbeFn = Callable[["ProbeContext", dict, dict], dict]

PROBE_REGISTRY: dict[str, ProbeFn] = {}


def register(kind: str) -> Callable[[ProbeFn], ProbeFn]:
    """Register a probe function under a builtin ``kind``."""

    def _decorator(fn: ProbeFn) -> ProbeFn:
        if kind in PROBE_REGISTRY:
            raise ValueError(f"probe kind already registered: {kind}")
        PROBE_REGISTRY[kind] = fn
        return fn

    return _decorator
