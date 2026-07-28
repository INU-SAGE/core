"""Mass-assignment probe: does a create/update endpoint accept client-controlled privileged fields?

The first business-logic class SAGE tests. Given a discovered JSON create body, send a baseline
create and then, one field at a time, a create that adds a *generic* privileged field with a
plausible privileged value (role=admin, ...). If the created object comes back with the
privileged field set to our value while the baseline did not, the server let the client assign a
field it should not control — privilege escalation via mass assignment.

Two details make this work on real APIs rather than only lenient echo servers:
- privileged fields are often enum-validated (role must be "admin", not a random marker), so we
  send plausible values and confirm by comparing baseline vs injected object;
- create endpoints usually have a unique field (email/username), so each request re-freshens any
  email/identifier-looking field. Field names/values are generic, not tied to any one app.
"""

from __future__ import annotations

import copy
import json
import re
import secrets
from typing import Any

import requests

from sage.execution.probes.base import ProbeContext, register

# Generic privileged field -> plausible privileged value (most impactful first).
_PRIV_VALUES: tuple[tuple[str, str], ...] = (
    ("role", "admin"),
    ("accounttype", "admin"),
    ("account_type", "admin"),
    ("usertype", "admin"),
    ("user_type", "admin"),
    ("group", "admin"),
    ("level", "admin"),
    ("status", "approved"),
)
_EMAILISH = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_UNIQUE_KEYS = ("email", "username", "login", "user", "userid", "handle", "nickname")


def common_registration_bodies() -> list[dict[str, Any]]:
    """Common self-registration shapes to try against a user-creation endpoint (email/username
    and password variants). _freshen() replaces the placeholder identifiers per attempt."""
    return [
        {"email": "placeholder@test.local", "password": "Passw0rd!123", "passwordRepeat": "Passw0rd!123"},
        {"email": "placeholder@test.local", "password": "Passw0rd!123"},
        {"username": "placeholder", "email": "placeholder@test.local", "password": "Passw0rd!123"},
        {"username": "placeholder", "password": "Passw0rd!123"},
    ]


def _freshen(base: dict[str, Any]) -> dict[str, Any]:
    """Give a fresh unique value to any email/identifier-looking field so repeated creates are valid."""
    body = copy.deepcopy(base)
    token = secrets.token_hex(6)
    for key, value in body.items():
        if not isinstance(value, str):
            continue
        if _EMAILISH.match(value) or ("@" in value and "." in value):
            body[key] = f"sagema_{token}@test.local"
        elif str(key).lower() in _UNIQUE_KEYS:
            body[key] = f"sagema_{token}"
    return body


def _created_object(body_text: str) -> dict[str, Any]:
    try:
        obj = json.loads(body_text)
    except (ValueError, TypeError):
        return {}
    if isinstance(obj, dict):
        data = obj.get("data", obj)
        if isinstance(data, dict):
            return data
    return {}


@register("mass_assignment_probe")
def run(ctx: ProbeContext, step: dict, request_cfg: dict[str, Any]) -> dict:
    target = str(step.get("target", ""))
    timeout = int(step.get("timeout_sec", 60))
    method = str(request_cfg.get("method", "POST")).upper()
    url = ctx.build_url(target, request_cfg)
    allowlist = ctx.scope_allowlist(step)
    # A caller may pass an explicit base body, or a list of candidate registration bodies to try
    # (auto-discovered create endpoint): SAGE self-registers a throwaway account to test with.
    templates: list[dict[str, Any]] = []
    if isinstance(request_cfg.get("json_template"), dict) and request_cfg["json_template"]:
        templates.append(request_cfg["json_template"])
    for candidate in request_cfg.get("candidate_bodies", []) or []:
        if isinstance(candidate, dict) and candidate:
            templates.append(candidate)
    if not templates:
        return {"observations": [], "stdout": "mass_assignment skipped: no base body", "stderr": "", "exit_code": 0, "runner": "builtin"}
    denial = ctx.scope_denial(url, allowlist)
    if denial is not None:
        return denial
    session = ctx.session(url)

    try:
        max_fields = max(1, min(int(request_cfg.get("max_fields", 5) or 5), len(_PRIV_VALUES)))
    except (TypeError, ValueError):
        max_fields = 5

    def create(body: dict[str, Any]):
        try:
            resp, denial = ctx.request_with_scope(
                session, method=method, url=url, params={}, data=None, json_body=body,
                headers={"Content-Type": "application/json"}, timeout=timeout, allow_redirects=False, allowlist=allowlist,
            )
        except (requests.Timeout, requests.RequestException):
            return None
        if denial is not None and "stderr" in denial:
            return None
        return resp

    # Find a base body whose baseline create succeeds (the working registration shape).
    base: dict[str, Any] | None = None
    baseline: dict[str, Any] = {}
    last_status = 0
    for template in templates[:4]:
        baseline_resp = create(_freshen(template))
        if baseline_resp is None:
            continue
        last_status = int(baseline_resp.status_code)
        if 200 <= last_status < 300:
            base = template
            baseline = _created_object(ctx.response_text(baseline_resp))
            break
    if base is None:
        return {"observations": [], "stdout": f"mass_assignment {url}: no working create body (last {last_status})", "stderr": "", "exit_code": 0, "runner": "builtin"}
    existing = {str(k).lower() for k in base}

    accepted: list[str] = []
    for field, priv_value in _PRIV_VALUES[:max_fields]:
        if field in existing or len(accepted) >= 3:
            continue
        body = _freshen(base)
        body[field] = priv_value
        resp = create(body)
        if resp is None:
            continue
        last_status = int(resp.status_code)
        if not 200 <= last_status < 300:
            continue
        created = _created_object(ctx.response_text(resp))
        # The client-supplied privileged value stuck, and it was not the baseline default.
        if str(created.get(field, "")).lower() == priv_value and str(baseline.get(field, "")).lower() != priv_value:
            accepted.append(field)

    findings: list[dict[str, Any]] = []
    if accepted:
        findings.append({
            "vuln_class": "MassAssignment",
            "status": "confirmed",
            "confidence": 0.85,
            "rationale": (
                "The create endpoint let the client set privileged field(s) "
                f"{', '.join(accepted)} (e.g. role=admin) that the baseline create did not — "
                "mass assignment / privilege escalation."
            ),
            "signals": ["mass_assignment_privileged_field_accepted"],
            "source": "mass_assignment",
            "proof": {"accepted_fields": accepted},
        })

    observations = ctx.diff_findings_to_observations(findings)
    stdout = f"mass_assignment {url}: last_status={last_status} accepted={accepted}"
    return {
        "observations": observations,
        "stdout": stdout,
        "stderr": "",
        "exit_code": 0,
        "runner": "builtin",
        "poc_evidence": {"accepted_fields": accepted} if accepted else {},
    }
