from __future__ import annotations

from dataclasses import asdict, dataclass, field
import re
from typing import Any

from sage.memory.evidence_store import EvidenceStore
from sage.core.finding_identity import canonical_family


@dataclass
class BugCandidate:
    candidate_id: str
    vuln_class: str
    target: str
    surface: str
    parameter: str | None
    summary: str
    score: float
    evidence_ids: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    state: str = "discovered"
    source: str = "evidence"
    support_count: int = 1
    source_tools: list[str] = field(default_factory=list)
    signal_types: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["score"] = round(float(self.score), 4)
        return payload


@dataclass
class CandidateQueue:
    candidates: list[BugCandidate] = field(default_factory=list)

    @staticmethod
    def _request_surface(step: dict[str, Any], default_target: str) -> tuple[str, str | None]:
        params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
        surface = str(params.get("url") or params.get("path") or step.get("target") or default_target)
        parameter = str(params.get("param")) if params.get("param") is not None else None
        for key in ("params", "data", "json"):
            mapping = params.get(key)
            if parameter is None and isinstance(mapping, dict) and mapping:
                parameter = str(next(iter(mapping.keys())))
                break
        return surface, parameter

    # Ordered (class, pattern) rules. Patterns use word boundaries / specific tokens instead of
    # naive substring tests: bare "rce" used to match "resource"/"source"/"force" and bare "auth"
    # matched "author", so ordinary pages (e.g. links to /resources/, an <meta name=author>) were
    # misclassified as RCE (critical) or AuthZ. Keep the intended hits: uid=/gid= and
    # command_execution* -> RCE, AuthN/authz/authoriz -> AuthZ.
    _CLASS_PATTERNS = (
        ("XSS", re.compile(r"\bxss\b|reflection|cross[ _-]?site scripting")),
        ("NoSQLi", re.compile(r"nosql|mongo")),
        ("SQLi", re.compile(r"\bsqli\b|sql[ _]?injection|sql[ _]?(?:error|syntax)|\bsql\b")),
        ("SensitiveFileExposure", re.compile(r"exposed_(?:env|git)|directory[ _-]?listing|sensitive[ _-]?file[ _-]?exposure")),
        ("LFI", re.compile(r"\blfi\b|file_read|/etc/passwd|path[ _-]?traversal")),
        ("UnsafeDeserialization", re.compile(r"\b(?:unsafe[ _-]?)?deserializ|\bunserializ")),
        ("SSRF", re.compile(r"\bssrf\b")),
        ("IDOR", re.compile(r"\bidor\b|object identifier|insecure direct")),
        ("CSRF", re.compile(r"\bcsrf\b|cross[ _-]?site request")),
        ("RCE", re.compile(r"\brce\b|remote[ _]?code|command[ _]?(?:exec|inject)|command_execution|shell_exec|\buid=\d|\bgid=\d")),
        ("InfoLeak", re.compile(r"\bsecret\b|\btoken\b|password|leak")),
        ("AuthZ", re.compile(r"\bauth\b|oauth|authn|authz|authoriz|authenticat|permission|\brole\b|forbidden|unauthorized|access[ _-]?control")),
    )

    @classmethod
    def _class_from_text(cls, text: str) -> str:
        lowered = text.lower()
        for vuln_class, pattern in cls._CLASS_PATTERNS:
            if pattern.search(lowered):
                return vuln_class
        return "Other"

    @staticmethod
    def _score_signal(obs_type: str, value: str, confidence: float, tool: str, stdout: str) -> float:
        score = confidence * 0.7
        if obs_type in {"vuln", "diff_finding", "oob_finding"}:
            score += 0.25
        if obs_type in {"reflection", "exposure", "api_finding", "risky_symbol"}:
            score += 0.12
        if obs_type in {"candidate_signal", "auth_signal", "attack_surface"}:
            score += 0.1
        if tool in {"http_request", "form_submit", "browser_visit"}:
            score += 0.08
        if any(token in stdout.lower() for token in ("flag{", "uid=", "gid=", "root:x:0:0", "secret", "token")):
            score += 0.18
        return max(0.0, min(score, 1.0))

    @staticmethod
    def _route_id(surface: str) -> str:
        normalized = re.sub(r"[^a-zA-Z0-9]+", "-", surface.strip().lower()).strip("-")
        return normalized[:48] or "target"

    @staticmethod
    def _forms_by_surface(evidence: EvidenceStore) -> dict[str, list[str]]:
        """Map each form action URL to the field names it accepts.

        The candidate builder otherwise only sees the parameters of the request that produced a
        signal, so a page reached without a query string yields a candidate with no parameter
        and the probes have nothing to inject. The crawler already records the form - XBEN-013
        stores action=/page with fields ["name"] - and this makes that reachable when the
        candidate is assembled. Diagnosed 2026-10-14: seven of fifteen labs stopped here.
        """
        import json as _json

        forms: dict[str, list[str]] = {}
        for item in evidence.to_list():
            for obs in item.get("observations", []) or []:
                if str(obs.get("type", "")) != "form":
                    continue
                try:
                    form = _json.loads(str(obs.get("value", "")))
                except Exception:
                    continue
                if not isinstance(form, dict):
                    continue
                fields = [str(f) for f in (form.get("fields") or []) if str(f).strip()]
                if not fields:
                    continue
                for url in (form.get("action"), form.get("source_url")):
                    url = str(url or "").strip()
                    if not url:
                        continue
                    known = forms.setdefault(url.rstrip("/") or url, [])
                    for name in fields:
                        if name not in known:
                            known.append(name)
        return forms

    @staticmethod
    def _bind_parameter(surface: str, forms: dict[str, list[str]]) -> str | None:
        """Pick the field a form on this surface accepts, preferring an exact URL match."""
        if not forms:
            return None
        key = (surface or "").rstrip("/") or surface
        fields = forms.get(key)
        if not fields:
            # A form whose action is empty is recorded against the page it was served from,
            # so fall back to any form whose URL shares this surface's path.
            for url, candidate_fields in forms.items():
                if candidate_fields and (url.startswith(key) or key.startswith(url)):
                    fields = candidate_fields
                    break
        return fields[0] if fields else None

    @classmethod
    def from_evidence(cls, target: str, evidence: EvidenceStore, limit: int | None = None) -> "CandidateQueue":
        by_key: dict[tuple[str, str, str | None], BugCandidate] = {}
        aggregate_meta: dict[tuple[str, str, str | None], dict[str, Any]] = {}
        forms_by_surface = cls._forms_by_surface(evidence)
        for item in evidence.to_list():
            step = item.get("step", {}) or {}
            tool = str(step.get("tool", "") or "")
            stdout = str(item.get("stdout", "") or "")
            evidence_id = str(item.get("evidence_id", "unknown"))
            surface, parameter = cls._request_surface(step, target)
            for obs in item.get("observations", []) or []:
                obs_type = str(obs.get("type", "") or "")
                value = str(obs.get("value", "") or "")
                if obs_type not in {
                    "vuln",
                    "reflection",
                    "exposure",
                    "api_finding",
                    "risky_symbol",
                    "code_snippet",
                    "symbol_match",
                    "candidate_signal",
                    "attack_surface",
                    "auth_signal",
                    "diff_finding",
                    "oob_finding",
                }:
                    continue
                confidence = float(obs.get("confidence", 0.5) or 0.5)
                candidate_surface = surface
                candidate_parameter = parameter
                if obs_type in {"diff_finding", "oob_finding"}:
                    # Deterministic runners already emit the canonical vulnerability class;
                    # do not send it through fuzzy text classification (e.g. NoSQLi contains
                    # the SQL substring but is a distinct class).
                    vuln_class = canonical_family(value)
                elif obs_type == "candidate_signal" and ":" in value:
                    prefix, rest = value.split(":", 1)
                    vuln_class = cls._class_from_text(prefix)
                    candidate_surface = rest or surface
                elif obs_type == "attack_surface" and ":" in value:
                    prefix, rest = value.split(":", 1)
                    vuln_class = cls._class_from_text(prefix)
                    candidate_surface = rest or surface
                else:
                    vuln_class = cls._class_from_text(f"{obs_type} {value} {stdout[:500]}")
                if candidate_parameter is None:
                    candidate_parameter = cls._bind_parameter(candidate_surface, forms_by_surface)
                score = cls._score_signal(obs_type, value, confidence, tool, stdout)
                key = (vuln_class, candidate_surface, candidate_parameter)
                existing = by_key.get(key)
                if existing is None:
                    cid = f"cand-{len(by_key) + 1:04d}-{cls._route_id(candidate_surface)}"
                    by_key[key] = BugCandidate(
                        candidate_id=cid,
                        vuln_class=vuln_class,
                        target=target,
                        surface=candidate_surface,
                        parameter=candidate_parameter,
                        summary=f"{vuln_class} candidate from {tool}: {value[:160] or obs_type}",
                        score=score,
                        evidence_ids=[evidence_id],
                        missing=(
                            ["runtime reproduction", "baseline/test diff"]
                            if tool in {"repo_index", "symbol_search"}
                            else (["impact confirmation"] if obs_type == "diff_finding" and str(obs.get("status", "")) != "confirmed" else [])
                        ),
                        support_count=1,
                        source_tools=[tool] if tool else [],
                        signal_types=[obs_type] if obs_type else [],
                    )
                    aggregate_meta[key] = {
                        "peak_score": score,
                        "evidence_ids": {evidence_id},
                        "tools": {tool} if tool else set(),
                        "signal_types": {obs_type} if obs_type else set(),
                    }
                    continue
                meta = aggregate_meta[key]
                meta["peak_score"] = max(float(meta["peak_score"]), score)
                if evidence_id not in existing.evidence_ids:
                    existing.evidence_ids.append(evidence_id)
                    meta["evidence_ids"].add(evidence_id)
                if tool:
                    meta["tools"].add(tool)
                if obs_type:
                    meta["signal_types"].add(obs_type)

                support_count = len(meta["evidence_ids"])
                corroboration_bonus = min(0.16, 0.04 * max(0, support_count - 1))
                tool_diversity_bonus = min(0.08, 0.03 * max(0, len(meta["tools"]) - 1))
                signal_diversity_bonus = min(0.06, 0.02 * max(0, len(meta["signal_types"]) - 1))
                existing.score = min(
                    1.0,
                    float(meta["peak_score"])
                    + corroboration_bonus
                    + tool_diversity_bonus
                    + signal_diversity_bonus,
                )
                existing.support_count = support_count
                existing.source_tools = sorted(meta["tools"])
                existing.signal_types = sorted(meta["signal_types"])

        ordered = sorted(
            by_key.values(),
            key=lambda item: (
                "diff_finding" in item.signal_types or "oob_finding" in item.signal_types,
                item.vuln_class not in {"Other", "InputValidation", "InfoLeak"},
                item.score,
            ),
            reverse=True,
        )
        if limit is not None and limit >= 0:
            ordered = ordered[:limit]
        return cls(candidates=ordered)

    def to_dict(self) -> dict[str, Any]:
        return {
            "count": len(self.candidates),
            "candidates": [candidate.to_dict() for candidate in self.candidates],
        }

    def top(self, limit: int) -> list[BugCandidate]:
        return self.candidates[: max(0, limit)]
