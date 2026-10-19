"""Builtin HTTP probes, extracted from ``HTTPRunner`` one strategy per module.

Importing this package registers every migrated probe in :data:`PROBE_REGISTRY`.
"""

from __future__ import annotations

from sage.execution.probes.base import PROBE_REGISTRY, ProbeContext, register

# Import side effect: each module registers its probe with PROBE_REGISTRY.
from sage.execution.probes import (  # noqa: E402,F401
    authz,
    command_injection,
    differential,
    identity_header,
    dir_brute,
    mass_assignment,
    misconfig,
    nosqli,
    object_id,
    oob,
    serialized_cookie,
    ssti,
    xss_exfil,
    xxe,
)

__all__ = ["PROBE_REGISTRY", "ProbeContext", "register"]
