"""Confirmation tracking and pending-plan pruning for concurrent execution."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlparse


_FAMILY_BY_FINDING = {
    "booleaninjection": "sqli",
    "sqli": "sqli",
    "reflectedxss": "xss",
    "xss": "xss",
    "ssti": "ssti",
    "nosqli": "nosqli",
    "ssrf": "ssrf",
    "rce": "rce",
    "argumentinjection": "rce",
    "xxe": "xxe",
    "xmlentityexpansion": "xxe",
    "openredirect": "misconfig",
    "corsmisconfiguration": "misconfig",
    "crlfinjection": "misconfig",
    "hostheaderinjection": "misconfig",
    "idor": "idor",
    "brokenaccesscontrol": "idor",
}

_FAMILY_BY_TOOL = {
    "differential_probe": "sqli",
    "dom_xss_probe": "xss",
    "xss_exfil_probe": "xss",
    "ssti_probe": "ssti",
    "command_injection_probe": "rce",
    "xxe_probe": "xxe",
    "nosqli_probe": "nosqli",
    "misconfig_probe": "misconfig",
    "authz_probe": "idor",
    "object_id_probe": "idor",
    "identity_header_probe": "idor",
}

_COMPETING_INJECTION_FAMILIES = {"sqli", "ssti", "nosqli"}


@dataclass
class ConfirmationPruner:
    state: Any
    stop_on_confirmed: bool
    targeted_families: set[str]
    step_signature: Callable[[dict], str]
    competitive_pruning: bool = False

    def step_family(self, step: dict) -> str:
        tool_name = str(step.get("tool", "") or "")
        family = _FAMILY_BY_TOOL.get(tool_name, "")
        if family or tool_name != "oob_probe":
            return family
        params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
        families = [str(item).lower() for item in params.get("families", []) if str(item)]
        return next(
            (item for item in families if item in {"ssrf", "rce", "xxe", "sqli"}),
            "ssrf",
        )

    def probe_key(self, step: dict, family: str | None = None) -> tuple[str, str, str]:
        params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
        raw_url = str(params.get("url", "") or step.get("target", "") or "")
        parsed = urlparse(raw_url)
        surface = (
            f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
            if parsed.netloc
            else raw_url.split("?", 1)[0]
        )
        return (
            family or self.step_family(step),
            surface.rstrip("/") or surface,
            str(params.get("param", "") or ""),
        )

    def remember_confirmations(self, step: dict, observations: list[dict]) -> int:
        added = 0
        if any(
            (str(item.get("type", "")) == "capability" and str(item.get("value", "")) == "challenge_goal_reached")
            or (str(item.get("type", "")) == "vuln" and str(item.get("value", "")) == "flag_like_secret_disclosed")
            for item in observations
        ):
            self.state.goal_reached = True
        for item in observations:
            if (
                str(item.get("type", "")) != "diff_finding"
                or str(item.get("status", "")).lower() != "confirmed"
            ):
                continue
            family = _FAMILY_BY_FINDING.get(
                str(item.get("value", "")).replace("_", "").lower(), ""
            )
            if not family:
                continue
            if family not in self.state.confirmed_families:
                added += 1
            self.state.confirmed_families.add(family)
            self.state.confirmed_probe_keys.add(self.probe_key(step, family))
        return added

    def should_prune(self, step: dict, *, budget_exhausted: bool = False) -> bool:
        goal_satisfied = bool(self.stop_on_confirmed and self.state.goal_reached)
        target_satisfied = bool(
            self.stop_on_confirmed
            and self.targeted_families & self.state.confirmed_families
        )
        if budget_exhausted or goal_satisfied or target_satisfied:
            target = str(step.get("target", "") or "")
            params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
            return target.startswith(("http://", "https://")) or str(
                params.get("url", "")
            ).startswith(("http://", "https://"))
        family = self.step_family(step)
        if not family:
            return False
        if self.competitive_pruning and family in _COMPETING_INJECTION_FAMILIES:
            _, surface, param = self.probe_key(step, family)
            if any(
                confirmed_family in _COMPETING_INJECTION_FAMILIES
                and confirmed_family != family
                and confirmed_surface == surface
                and confirmed_param == param
                for confirmed_family, confirmed_surface, confirmed_param in self.state.confirmed_probe_keys
            ):
                return True
        if self.probe_key(step, family) in self.state.confirmed_probe_keys:
            return True
        return bool(
            self.stop_on_confirmed
            and family in self.targeted_families
            and family in self.state.confirmed_families
        )

    def prune_pending(
        self,
        *,
        queued_at: dict[int, float],
        add_metric: Callable[[str, int], None],
        budget_exhausted: bool = False,
    ) -> int:
        return self.prune_where(
            lambda step: self.should_prune(step, budget_exhausted=budget_exhausted),
            queued_at=queued_at,
            add_metric=add_metric,
        )

    def prune_where(
        self,
        predicate: Callable[[dict], bool],
        *,
        queued_at: dict[int, float],
        add_metric: Callable[[str, int], None],
        metric_name: str = "steps_pruned",
    ) -> int:
        """Remove queued steps matching a run-time fact and repair pending indexes."""
        kept = deque()
        pruned: list[dict] = []
        while self.state.plan:
            candidate = self.state.plan.popleft()
            if predicate(candidate):
                pruned.append(candidate)
            else:
                kept.append(candidate)
        self.state.plan.extend(kept)
        for candidate in pruned:
            queued_at.pop(id(candidate), None)
            tool_name = str(candidate.get("tool", "") or "")
            self.state.pending_step_signatures.discard(self.step_signature(candidate))
            if tool_name and not any(
                str(item.get("tool", "") or "") == tool_name for item in self.state.plan
            ):
                self.state.pending_tools.discard(tool_name)
        if pruned:
            add_metric(metric_name, len(pruned))
        return len(pruned)
