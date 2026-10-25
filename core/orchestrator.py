from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import time
from typing import Callable
from urllib.parse import urljoin, urlparse
from uuid import uuid4

from sage.core.planner import AdaptivePlannerSelfCorrection
from sage.core.budget import BudgetedLLMClient, CandidateCRSBudget, HTTPRequestBudget, LLMCallBudget
from sage.core.plan_executor import ExecState, PlanExecutor
from sage.core.candidates import CandidateQueue
from sage.core.offline import build_offline_focus_bundle, write_candidate_files
from sage.core.policy import ProgramPolicyGate, SafetyApprovalGate
from sage.core.program_policy import ProgramPolicy
from sage.core.scheduler import Scheduler
from sage.core.scope_guard import ScopeGuard
from sage.core.oob_payloads import build_oob_findings, is_urlish_parameter
from sage.core.identity import identities_from_config
from sage.core import planner_payloads
from sage.core import planner_probe_steps
from sage.core import handoff_pipeline
from sage.core.candidate_triage import triage_candidates
from sage.execution import signal_packs
from sage.execution.oob_collaborator import OOBListener, OOBPollClient
from sage.execution.runner import ExecutionRuntime
from sage.memory.kg import KnowledgeGraph
from sage.memory.evidence_store import EvidenceStore
from sage.registry.loader import load_tools_manifest
from sage.reporting.report_html import build_html_report
from sage.reporting.report_md import build_markdown_report
from sage.core.verifier import VerificationJudge
from sage.core.validation_round import ValidationRound
from sage.llm.usage_ledger import LLMUsageLedger
from sage.handoff.models import (
    AffectedSurface,
    BaselineObservation,
    DataFlow,
    EvidenceRef,
    FindingCandidate,
    FlowEndpoint,
    FlowSanitizer,
    ImpactAnalysis,
    PocPlan,
    PocResult,
    SecurityControls,
    TestContext,
    TestObservation,
    utc_now_iso,
)
from sage.handoff.store import HandoffStore
from sage.handoff.validator import HandoffValidator, ValidationStatus
from sage.handoff.poc_exporter import (
    confirmation_signals,
    dumps_redacted_json,
    redact_poc_text,
)
from sage.handoff.evidence_artifacts import dumps_sanitized_har
from sage.handoff.screenshot_redactor import redact_screenshot
from sage.handoff.submission_index import write_submission_index
from sage.targets import detect_target_spec
from sage.utils.io import read_text
from sage.utils.io import write_text
from sage.utils.logger import get_logger

_DEFAULT_BURP_MCP_URL = "http://127.0.0.1:9876"


@dataclass
class RunConfig:
    """Bundles the per-run mode and behavior flags for a single orchestrator run.

    Keeping these together (instead of threading a dozen loose parameters through
    every internal helper) is the seed of a mode-as-object design: offline/wargame/
    poc/handoff behavior can be derived from one object rather than scattered flags.
    """

    force: bool = False
    resume: bool = False
    scenario: str = "default"
    scope_allowlist: list[str] = field(default_factory=list)
    scan_mode: str = "balanced"
    instruction: str = ""
    handoff_enabled: bool = False
    handoff_dir: str | Path = field(default_factory=lambda: Path("artifacts") / "handoff")
    no_auto_poc: bool = False
    wargame_mode: bool = False
    max_candidates: int | None = None
    llm_budget_usd: float | None = None
    max_requests: int | None = None
    max_rps: float | None = None
    max_wall_time_sec: float | None = None
    max_network_concurrency: int | None = None
    max_retries: int | None = None
    retry_backoff_sec: float | None = None
    stop_on_confirmed: bool = False
    identities: list[dict] = field(default_factory=list, repr=False)
    imported_request: dict | None = field(default=None, repr=False)
    dynamic_instruction_provider: Callable[[], str] | None = None
    verification_enabled: bool = True
    tls_verify: bool = True
    allow_dangerous_browser_actions: bool = False
    max_dangerous_browser_clicks: int = 0
    burp_enabled: bool = False
    burp_approved: bool = False
    burp_mcp_url: str = _DEFAULT_BURP_MCP_URL
    program_policy: ProgramPolicy | None = None

_KNOWN_VALUE_PATTERNS = (
    re.compile(r"(flag\{[^}]+\})", re.IGNORECASE),
    re.compile(r"(?i)\b(rand_key|password|secret|token|salt)\b.{0,80}"),
)

_SCAN_MODE_CRAWL_LIMITS = {
    "quick": (5, 3, 8, 1, 40),
    "balanced": (10, 6, 16, 2, 80),
    "deep": (18, 10, 30, 3, 120),
}
_SCAN_MODE_CAPTURED_TEMPLATE_LIMITS = {"quick": 4, "balanced": 8, "deep": 16}
_SCAN_MODE_CAPTURED_POINT_LIMITS = {"quick": 2, "balanced": 5, "deep": 10}
_SCAN_MODE_IMPORTED_POINT_LIMITS = {"quick": 4, "balanced": 8, "deep": 16}


def _differential_probe_step(
    target: str,
    template_id: str,
    method: str,
    param: str,
    param_path: list,
    location: str,
    planner_source: str,
    planner_rationale: str,
) -> dict:
    return {
        "tool": "differential_probe",
        "target": target,
        "params": {
            "template_id": template_id,
            "method": method,
            "param": param,
            "param_path": param_path,
            "location": location,
            "payloads": [],
            "adaptive_sql": True,
            "marker": planner_payloads.DIFF_MARKER,
        },
        "time_based": True,
        "planner_source": planner_source,
        "planner_rationale": planner_rationale,
    }


def _oob_finding_observation(finding: dict) -> dict:
    return {
        "type": "oob_finding",
        "value": finding["vuln_class"],
        "status": finding["status"],
        "confidence": finding["confidence"],
        "rationale": finding["rationale"],
        "signals": finding["signals"],
    }


def _authz_probe_step(
    target: str,
    template_id: str,
    method: str,
    planner_source: str,
    planner_rationale: str,
    extra_params: dict,
    max_identities: int = 2,
) -> dict:
    params = {"template_id": template_id, "method": method, "max_identities": max_identities}
    params.update(extra_params)
    return {
        "tool": "authz_probe",
        "target": target,
        "params": params,
        "time_based": True,
        "planner_source": planner_source,
        "planner_rationale": planner_rationale,
    }


@dataclass
class SAGECoreOrchestrator:
    profile: str = "safe"
    planner: AdaptivePlannerSelfCorrection = field(default_factory=AdaptivePlannerSelfCorrection)
    policy: SafetyApprovalGate = field(default_factory=SafetyApprovalGate)
    scope_guard: ScopeGuard = field(default_factory=ScopeGuard)
    scheduler: Scheduler = field(default_factory=Scheduler)
    runtime: ExecutionRuntime = field(default_factory=ExecutionRuntime)
    kg: KnowledgeGraph = field(default_factory=KnowledgeGraph)
    evidence: EvidenceStore = field(default_factory=EvidenceStore)
    llm_usage_budget: LLMCallBudget | None = field(default=None, init=False, repr=False)
    llm_usage_ledger: LLMUsageLedger | None = field(default=None, init=False, repr=False)

    @staticmethod
    def _safe_target(target: str) -> str:
        return target.replace("://", "_").replace("/", "_").replace(":", "_")

    @classmethod
    def _target_root_dir(cls, project_root: Path, target: str) -> Path:
        return project_root / "artifacts" / cls._safe_target(target)

    @staticmethod
    def _next_run_dir(target_root: Path) -> Path:
        existing = []
        for child in target_root.iterdir() if target_root.exists() else []:
            if not child.is_dir() or not child.name.startswith("run-"):
                continue
            try:
                existing.append(int(child.name.split("-")[-1]))
            except ValueError:
                continue
        next_idx = (max(existing) + 1) if existing else 1
        return target_root / f"run-{next_idx:03d}"

    @staticmethod
    def _latest_run_dir(target_root: Path) -> Path | None:
        latest = target_root / "latest"
        pointer = latest / "pointer.txt"
        if pointer.exists():
            try:
                pointed = target_root / read_text(str(pointer)).strip()
                if pointed.is_dir() and pointed.name.startswith("run-"):
                    return pointed
            except OSError:
                pass
        if latest.exists():
            return latest
        runs = sorted(
            [child for child in target_root.iterdir() if child.is_dir() and child.name.startswith("run-")],
            key=lambda item: item.name,
        ) if target_root.exists() else []
        return runs[-1] if runs else None

    @staticmethod
    def _sync_latest_dir(target_root: Path, out_dir: Path, file_names: list[str]) -> None:
        latest_path = target_root / "latest"
        write_text(str(latest_path / "pointer.txt"), out_dir.name)
        for name in file_names:
            src = out_dir / name
            if src.exists():
                dst = latest_path / name
                try:
                    if src.resolve() == dst.resolve() or (dst.exists() and src.samefile(dst)):
                        continue
                except OSError:
                    pass
                if src.is_dir():
                    if dst.exists():
                        shutil.rmtree(dst)
                    shutil.copytree(src, dst)
                else:
                    if dst.exists():
                        if dst.is_dir():
                            shutil.rmtree(dst)
                        else:
                            dst.unlink()
                    try:
                        os.link(src, dst)
                    except OSError:
                        write_text(str(dst), read_text(str(src)))

    @staticmethod
    def _build_claims(step: dict, evidence_id: str, observations: list[dict]) -> list[dict]:
        claims: list[dict] = []
        tool = step.get("tool", "unknown")
        for obs in observations:
            claims.append(
                {
                    "claim_id": f"clm-{uuid4().hex[:10]}",
                    "kind": "observation_claim",
                    "tool": tool,
                    "statement": f"{obs.get('type')}={obs.get('value')}",
                    "confidence": obs.get("confidence", 0.5),
                    "evidence_links": [evidence_id],
                    "status": "supported",
                }
            )
        return claims

    @staticmethod
    def _step_signature(step: dict) -> str:
        tool = str(step.get("tool", ""))
        target = str(step.get("target", ""))
        params = step.get("params", {})
        if tool == "http_request" and isinstance(params, dict):
            method = str(params.get("method", "GET")).upper()
            url = str(params.get("url", "") or "").strip()
            path = str(params.get("path", "") or "").strip()
            if not url and path:
                if path.startswith(("http://", "https://")):
                    url = path
                else:
                    url = urljoin(target.rstrip("/") + "/", path.lstrip("/"))
            if url:
                parsed = urlparse(url)
                canonical_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
                query_params = params.get("params", {})
                body_data = params.get("data", {})
                json_body = params.get("json", {})
                signature_payload = {
                    "method": method,
                    "url": canonical_url,
                    "headers": params.get("headers", {}),
                    "params": query_params if isinstance(query_params, dict) else query_params,
                    "data": body_data if isinstance(body_data, dict) else body_data,
                    "json": json_body if isinstance(json_body, dict) else json_body,
                }
                try:
                    params_text = json.dumps(signature_payload, sort_keys=True, ensure_ascii=True)
                except TypeError:
                    params_text = str(signature_payload)
                return f"{tool}|{params_text}"
        if tool == "browser_visit" and isinstance(params, dict):
            url = str(params.get("url", "") or "").strip()
            path = str(params.get("path", "") or "").strip()
            if not url and path:
                url = urljoin(target.rstrip("/") + "/", path.lstrip("/"))
            if url:
                parsed = urlparse(url)
                canonical_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
                return f"{tool}|{canonical_url}"
        if tool in {"differential_probe", "oob_probe", "misconfig_probe", "ssti_probe", "nosqli_probe", "authz_probe", "object_id_probe", "identity_header_probe"} and isinstance(params, dict):
            url = str(params.get("url", "") or target).strip()
            parsed = urlparse(url)
            canonical_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}" if parsed.netloc else url.split("?", 1)[0]
            return f"{tool}|{canonical_url}|{str(params.get('param', '') or '')}|{str(params.get('location', '') or '')}"
        if tool == "dom_xss_probe" and isinstance(params, dict):
            url = str(params.get("url", "") or target).strip()
            parsed = urlparse(url)
            canonical_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
            actions = params.get("actions", [])
            try:
                action_signature = json.dumps(actions, sort_keys=True, ensure_ascii=True) if actions else ""
            except TypeError:
                action_signature = str(actions)
            return f"{tool}|{canonical_url}|{str(params.get('param', '') or '')}|{action_signature}"
        try:
            params_text = json.dumps(params, sort_keys=True, ensure_ascii=True)
        except TypeError:
            params_text = str(params)
        return f"{tool}|{target}|{params_text}"

    @staticmethod
    def _is_multi_instance_tool(tool_name: str) -> bool:
        return tool_name in {"http_request", "form_submit", "browser_visit", "agent_shell", "mcp_probe", "differential_probe", "oob_probe", "misconfig_probe", "authz_probe", "dom_xss_probe", "xss_exfil_probe", "ssti_probe", "nosqli_probe", "mass_assignment_probe", "serialized_cookie_probe", "object_id_probe", "identity_header_probe"}

    def _dedupe_plan(self, steps: list[dict]) -> list[dict]:
        seen: set[str] = set()
        unique: list[dict] = []
        for step in steps:
            signature = self._step_signature(step)
            if signature in seen:
                continue
            seen.add(signature)
            unique.append(step)
        return unique

    def _run_autonomous_auth(self, target: str, scope_allowlist: list[str], *, auto_auth: bool, auto_idor: bool) -> None:
        """Self-register/log in (and optionally two-identity IDOR) through the scoped, budgeted
        runner so provisioning requests are metered like the scan. Memory-only credentials."""
        from sage.core.auto_auth import provision_token
        from sage.core.bola import find_bola_with_pair, provision_bola_pair

        http_runner = getattr(self.runtime, "http", None)
        if http_runner is None or not hasattr(http_runner, "scoped_json_post"):
            return
        parsed = urlparse(target if "://" in target else f"http://{target}")
        origin = f"{parsed.scheme}://{parsed.netloc}"
        allowlist = list(scope_allowlist) or [parsed.hostname or parsed.netloc]

        def post(path, body):
            return http_runner.scoped_json_post(origin + path, body, allowlist)

        def get(path, headers):
            return http_runner.scoped_get(origin + path, headers, allowlist)

        if auto_auth:
            provisioned = provision_token(post)
            if provisioned and hasattr(self.runtime, "configure_browser_session"):
                self.runtime.configure_browser_session(
                    target=target, storage_state={}, session_storage={}, cookies=[],
                    headers={"Authorization": f"Bearer {provisioned['token']}"},
                    identity_name="auto", make_default=True,
                )
        if auto_idor:
            # Try the observed form/session flow before guessing JSON registration bodies.
            # A form-only server can fail hard when a JSON request omits its password field.
            from requests import Session, utils
            from sage.core.form_idor import find_form_idor

            form_finding, form_identities = find_form_idor(
                lambda session, method, url, data: http_runner.scoped_session_request(
                    session, method=method, url=url, data=data, allowlist=allowlist,
                ),
                Session,
                lambda session: utils.dict_from_cookiejar(session.cookies),
                origin,
                on_landing=self._seed_authenticated_surface,
            )
            added = identities_from_config(form_identities)
            if added:
                http_runner.identities = list(getattr(http_runner, "identities", []) or []) + added
                os.environ["SAGE_AUTHZ_ENABLED"] = "1"
            if form_finding:
                form_finding["source_tool"] = "auto_idor_form"
                self._seed_finding(form_finding, target)
            if form_finding or len(form_identities) == 2:
                return

            pair = provision_bola_pair(post)
            if pair is not None:
                attacker, victim = pair
                finding = find_bola_with_pair(post, get, attacker, victim)
                if finding:
                    finding["source_tool"] = "auto_idor"
                    finding["endpoint"] = origin + str(finding.get("endpoint", ""))
                    self._seed_finding(finding, target)
                # Feed the same two self-provisioned accounts into authz_probe's identity
                # list, so its anon+A+B replay also covers whatever the crawler discovers
                # later in the run (basket/order/whatever the app calls it) - not just
                # bola's own fixed template list.
                self._add_auto_idor_identities(attacker, victim)

    def _seed_authenticated_surface(self, url: str, body: str) -> None:
        """Record the endpoints a post-login page names, so discovery can reach them.

        The form/session path above authenticates and fetches the landing page in order to
        decide whether a cross-user read is possible. Everything that page names was then
        thrown away, and a post-login surface is exactly what an anonymous crawl cannot find:
        one lab's IDOR sits at a URL that appears only inside the profile page's own jQuery
        call, so no probe could be pointed at it however correct the probe was.
        """
        from sage.core.deterministic import extract_endpoints_from_text

        try:
            found = extract_endpoints_from_text(body or "", url, limit=40)
        except Exception:
            return
        observations = [
            {"type": "endpoint", "value": endpoint, "confidence": 0.7, "source": "auto_idor_landing"}
            for endpoint in found
            if endpoint
        ]
        if not observations:
            return
        step = {
            "tool": "auto_idor_landing",
            "target": url,
            "params": {"url": url},
            "planner_source": "autonomous",
            "planner_rationale": "endpoints named by an authenticated landing page",
        }
        result = {
            "observations": observations,
            "stdout": f"authenticated surface at {url}: {len(observations)} endpoints",
            "stderr": "", "exit_code": 0, "runner": "builtin",
        }
        evidence_item = self.evidence.add(step, result, observations)
        self.kg.apply_evidence(evidence_item)

    def _seed_finding(self, finding: dict, target: str) -> None:
        """Inject an externally-obtained confirmed finding (e.g. autonomous IDOR/mass assignment)
        into the evidence store as a diff_finding so it flows into candidates and the report."""
        vuln_class = str(finding.get("vuln_class", "") or "")
        if not vuln_class:
            return
        surface = str(finding.get("endpoint", "") or target)
        observation = {
            "type": "diff_finding",
            "value": vuln_class,
            "status": str(finding.get("status", "confirmed")),
            "confidence": float(finding.get("confidence", 0.85)),
            "rationale": str(finding.get("rationale", "")),
            "signals": list(finding.get("signals", []) or []),
        }
        if isinstance(finding.get("proof"), dict):
            observation["proof"] = dict(finding["proof"])
        step = {
            "tool": str(finding.get("source_tool", "autonomous_probe")),
            "target": surface,
            "params": {"url": surface},
            "planner_source": "autonomous",
            "planner_rationale": observation["rationale"] or f"autonomous {vuln_class} finding",
        }
        result = {"observations": [observation], "stdout": observation["rationale"], "stderr": "", "exit_code": 0, "runner": "builtin"}
        evidence_item = self.evidence.add(step, result, [observation])
        self.kg.apply_evidence(evidence_item)

    def _configure_identities(self, identities: list[dict]) -> None:
        """Load operator-provided identities onto the HTTP runner for the access-control probe.

        Credentials are held only on the runner (not in steps/evidence), so session tokens are
        never persisted. Silently ignored if the runtime has no HTTP runner.
        """
        http_runner = getattr(self.runtime, "http", None)
        parsed = identities_from_config(identities)
        if http_runner is not None:
            http_runner.identities = parsed
        # Flag (name only, no credentials) so the planner emits access-control probes only when
        # identities are actually configured.
        if parsed:
            os.environ["SAGE_AUTHZ_ENABLED"] = "1"
        else:
            os.environ.pop("SAGE_AUTHZ_ENABLED", None)

    def _add_auto_idor_identities(self, attacker: dict, victim: dict) -> None:
        """Append bola's self-provisioned attacker/victim tokens to the identity list
        ``authz_probe`` replays against, so its general anon+A+B check also covers whatever
        the crawler discovers later in the run — not just bola's own fixed template list.

        Appends to (never replaces) any operator-provided ``--identities-file`` identities
        configured earlier via ``_configure_identities``.
        """
        http_runner = getattr(self.runtime, "http", None)
        if http_runner is None:
            return
        added = identities_from_config([
            {"name": "auto_idor_a", "headers": {"Authorization": f"Bearer {attacker['token']}"}},
            {"name": "auto_idor_b", "headers": {"Authorization": f"Bearer {victim['token']}"}},
        ])
        if not added:
            return
        http_runner.identities = list(getattr(http_runner, "identities", []) or []) + added
        os.environ["SAGE_AUTHZ_ENABLED"] = "1"

    def _configure_browser(self) -> None:
        """Flag browser availability so the planner only emits DOM-XSS probes when a JS backend
        exists, and wire the shared escalation LLM onto the runners."""
        try:
            import playwright.sync_api  # noqa: F401

            os.environ["SAGE_BROWSER_ENABLED"] = "1"
        except Exception:
            os.environ.pop("SAGE_BROWSER_ENABLED", None)
        self._configure_escalation_llm()

    def _configure_escalation_llm(self) -> None:
        """Attach an escalation LLM to the HTTP (WAF-bypass) and browser (XSS payload) runners.

        The LLM only *proposes* payload variants; the diff engine / browser still confirm, so it
        cannot add false positives. Left as None (deterministic heuristic fallback) when offline
        or no LLM is configured."""
        offline = os.environ.get("SAGE_OFFLINE_MODE", "").strip().lower() in {"1", "true", "yes", "on"}
        no_calls = str(os.environ.get("SAGE_MAX_LLM_CALLS", "")).strip() == "0"
        configured = any(
            key.startswith("SAGE_ESCALATE_LLM_") or key.startswith("SAGE_LLM_") for key in os.environ
        )
        client = None
        if not (offline or no_calls or not configured):
            try:
                from sage.llm.client import LLMClient

                client = LLMClient.from_env("SAGE_ESCALATE_LLM", fallback_prefix="SAGE_LLM")
                if self.llm_usage_budget is not None:
                    client = BudgetedLLMClient(
                        client=client,
                        budget=self.llm_usage_budget,
                        purpose="escalation",
                    )
            except Exception:
                client = None
        for attr in ("http", "browser"):
            runner = getattr(self.runtime, attr, None)
            if runner is not None:
                runner.llm = client

    def _start_oob_listener(self) -> tuple[OOBListener | OOBPollClient | None, str]:
        """Start the out-of-band collaborator for this run.

        Active OOB probing is high-risk, so it only runs under the ``exploit`` profile
        (matching the policy gate). ``SAGE_OOB_DISABLE`` opts out; ``SAGE_OOB_BASE_URL``
        points probes at an external collaborator instead of the local listener (whose
        callbacks are then correlated out of band, so no local listener is started).
        """
        if os.environ.get("SAGE_OOB_DISABLE", "").strip().lower() in {"1", "true", "yes", "on"}:
            return None, ""
        if self.profile != "exploit":
            return None, ""
        external = os.environ.get("SAGE_OOB_BASE_URL", "").strip()
        if external:
            poll_url = os.environ.get("SAGE_OOB_POLL_URL", "").strip()
            if not poll_url:
                return None, external.rstrip("/")
            try:
                client = OOBPollClient(
                    base_url=external,
                    poll_url=poll_url,
                    api_key=os.environ.get("SAGE_OOB_API_KEY", ""),
                    timeout=float(os.environ.get("SAGE_OOB_POLL_TIMEOUT_SEC", "5") or 5),
                    wait_sec=float(os.environ.get("SAGE_OOB_POLL_WAIT_SEC", "5") or 5),
                ).start()
            except (TypeError, ValueError):
                return None, external.rstrip("/")
            return client, external.rstrip("/")
        try:
            listener = OOBListener(advertise_host=os.environ.get("SAGE_OOB_ADVERTISE_HOST") or None).start()
        except OSError:
            return None, ""
        return listener, listener.base_url

    def _correlate_oob(self, *, listener: OOBListener | OOBPollClient, target: str) -> None:
        """Match sent OOB probe tokens against received callbacks and record confirmed findings.

        Reads every ``oob_probe`` observation from the evidence store, asks the listener which
        tokens called back, and writes an ``oob_finding`` evidence entry per confirmed class so
        the deterministic confirmation layer surfaces it like any other finding.
        """
        probes = [
            obs
            for item in self.evidence.to_list()
            for obs in (item.get("observations", []) or [])
            if str(obs.get("type", "")) == "oob_probe"
        ]
        if not probes:
            return
        tokens = [str(obs.get("token", "")) for obs in probes if obs.get("token")]
        received = listener.received_tokens(tokens)
        findings = build_oob_findings(probes, received)
        for finding in findings:
            family = next((signal.split(":", 1)[1] for signal in finding["signals"] if signal.startswith("oob_callback:")), "")
            probe = next((p for p in probes if p.get("family") == family and not p.get("control") and p.get("token") in received), None)
            if probe is None:
                continue
            hits = [
                h for h in listener.interactions()
                if any(h.mentions(str(p.get("token"))) for p in probes if p.get("family") == family and not p.get("control") and p.get("token") in received)
            ]
            for hit in hits:
                finding["rationale"] += (
                    f" Correlated callback: {hit.method} {urlparse(hit.path).path} "
                    f"from {hit.remote} at {hit.ts:.3f}."
                )

        observations: list[dict] = [
            _oob_finding_observation(finding) for finding in findings
        ]

        # XSS-exfil chain: a bot executed our XSS and beaconed data (its cookie/flag) back.
        # Lift the exfiltrated value out of the callback as a captured secret -> FlagCapture.
        for probe in probes:
            if str(probe.get("family", "")) != "xss_exfil":
                continue
            token = str(probe.get("token", ""))
            if not token or token not in received:
                continue
            for exfiltrated in listener.exfil_for_token(token):
                observations.append({"type": "secret", "value": exfiltrated, "confidence": 0.99})

        if not observations:
            return
        classes = sorted({o.get("value") for o in observations if o.get("type") == "oob_finding"})
        step = {"tool": "oob_correlation", "target": target}
        result = {
            "runner": "builtin",
            "exit_code": 0,
            "stdout": f"OOB callbacks confirmed: {', '.join(classes) or 'exfil'}",
            "stderr": "",
        }
        evidence_item = self.evidence.add(step, result, observations)
        self.kg.apply_evidence(evidence_item)

    @staticmethod
    def _verification_driven_max_loops() -> int:
        raw = str(os.environ.get("SAGE_VERIFY_DRIVEN_MAX_LOOPS", "2")).strip()
        try:
            return max(0, min(int(raw), 5))
        except Exception:
            return 2

    @staticmethod
    def _verification_llm_configured() -> bool:
        prefixes = (
            "SAGE_VERIFY_LLM",
            "SAGE_REVIEW_PRIMARY_LLM",
            "SAGE_REVIEW_SECONDARY_LLM",
            "SAGE_POC_LLM",
        )
        suffixes = ("BASE_URL", "MODEL", "API_KEY", "PROVIDER", "TIMEOUT_SEC")
        env = os.environ
        return any(f"{prefix}_{suffix}" in env for prefix in prefixes for suffix in suffixes)

    @staticmethod
    def _allow_unscoped_risky_mode() -> bool:
        return os.environ.get("SAGE_ALLOW_UNSCOPED_RISKY", "").strip().lower() in {"1", "true", "yes", "on"}

    @staticmethod
    def _is_loopback_web_target(target: str) -> bool:
        spec = detect_target_spec(target)
        if spec.kind != "web":
            return False
        parsed = urlparse(spec.normalized)
        return (parsed.hostname or "").lower() in {"localhost", "127.0.0.1", "::1"}

    @staticmethod
    def _risk_mode_requires_explicit_scope(
        profile: str,
        handoff_enabled: bool,
        no_auto_poc: bool,
        wargame_mode: bool,
    ) -> bool:
        if str(profile or "").strip().lower() == "exploit":
            return True
        if wargame_mode:
            return True
        if handoff_enabled and not no_auto_poc:
            return True
        return False

    def _enforce_risky_scope_requirement(
        self,
        target: str,
        final_scope: list[str],
        cfg: RunConfig,
    ) -> None:
        if not self._risk_mode_requires_explicit_scope(
            profile=self.profile,
            handoff_enabled=cfg.handoff_enabled,
            no_auto_poc=cfg.no_auto_poc,
            wargame_mode=cfg.wargame_mode,
        ):
            return
        spec = detect_target_spec(target)
        if spec.kind != "web" or self._is_loopback_web_target(target):
            return
        if final_scope or self._allow_unscoped_risky_mode():
            return
        raise RuntimeError(
            "explicit --scope is required for exploit, wargame, or automatic PoC execution against a remote web target"
        )

    @staticmethod
    def _verification_followup_instruction(verification: dict) -> str:
        next_actions = [str(item).strip() for item in (verification.get("next_actions", []) or []) if str(item).strip()]
        probe_recommendations = [
            item for item in (verification.get("probe_recommendations", []) or []) if isinstance(item, dict)
        ][:5]
        reason = str(verification.get("reason", "") or "").strip()
        parts = ["Use verification feedback to plan the next highest-signal validation steps."]
        if reason:
            parts.append(f"Verification reason: {reason}")
        if next_actions:
            parts.append("Required follow-up actions:")
            parts.extend(f"- {item}" for item in next_actions[:5])
        if probe_recommendations:
            parts.append("Structured probe recommendations (preserve tool, target, params, success criteria, and safety constraints):")
            parts.append(json.dumps(probe_recommendations, ensure_ascii=True))
        return "\n".join(parts)

    @staticmethod
    def _extract_known_values(evidence: EvidenceStore) -> list[str]:
        values: list[str] = []
        for item in evidence.to_list():
            stdout = str(item.get("stdout", "") or "")
            for pattern in _KNOWN_VALUE_PATTERNS:
                for match in pattern.findall(stdout):
                    text = match if isinstance(match, str) else " ".join(part for part in match if part)
                    text = str(text).strip()
                    if text and text not in values:
                        values.append(text[:180])
                        if len(values) >= 8:
                            return values
            for obs in item.get("observations", []) or []:
                value = str(obs.get("value", "") or "").strip()
                if any(token in value.lower() for token in ("flag", "password", "secret", "token", "rand_key", "salt")):
                    if value not in values:
                        values.append(value[:180])
                        if len(values) >= 8:
                            return values
        return values

    @staticmethod
    def _has_dynamic_execution_evidence(evidence: EvidenceStore) -> bool:
        helper = getattr(VerificationJudge, "_has_dynamic_validation_evidence", None)
        if callable(helper):
            return bool(helper(evidence))
        for item in evidence.to_list():
            step = item.get("step", {}) or {}
            tool = str(step.get("tool", "") or "")
            exit_code = int(item.get("exit_code", 0) or 0)
            stdout = str(item.get("stdout", "") or "").strip()
            if exit_code != 0:
                continue
            if tool in {"http_request", "form_submit", "browser_visit"} and stdout:
                return True
            if tool == "agent_shell":
                command = str((step.get("params", {}) or {}).get("command", "") or "")
                if any(token in command for token in ("python", "curl", "solve.py", "exploit")) and stdout:
                    return True
        return False

    @staticmethod
    def _exploit_phase(evidence: EvidenceStore) -> str:
        items = evidence.to_list()
        has_repo = any((item.get("step", {}) or {}).get("tool") in {"repo_index", "symbol_search"} for item in items)
        has_values = any(any(token in str(item.get("stdout", "")).lower() for token in ("password", "secret", "rand_key", "salt", "token")) for item in items)
        has_poc_script = any("solve.py" in str((item.get("step", {}) or {}).get("params", {}).get("command", "")) for item in items)
        has_dynamic = SAGECoreOrchestrator._has_dynamic_execution_evidence(evidence)
        if not has_repo:
            return "read_code"
        if not has_values:
            return "extract_values"
        if not has_poc_script:
            return "build_payload"
        if not has_dynamic:
            return "execute_poc"
        return "validate_response"

    def _verification_handoff_payload(self, verification: dict) -> dict:
        return {
            "goal": "Continue from Claude review into concrete Codex execution.",
            "profile": self.profile,
            "phase": self._exploit_phase(self.evidence),
            "execution_required": True,
            "reason": str(verification.get("reason", "") or "").strip(),
            "next_actions": [str(item).strip() for item in (verification.get("next_actions", []) or []) if str(item).strip()][:6],
            "analysis_mode": str(verification.get("analysis_mode", "") or "").strip(),
            "candidate_assessments": [
                item for item in (verification.get("candidate_assessments", []) or []) if isinstance(item, dict)
            ][:8],
            "probe_recommendations": [
                item for item in (verification.get("probe_recommendations", []) or []) if isinstance(item, dict)
            ][:8],
            "known_values": self._extract_known_values(self.evidence),
            "must_not_stop_at_static_analysis": True,
        }

    def _extract_handoff_candidates(self, target: str, store: HandoffStore) -> list[FindingCandidate]:
        candidates: list[FindingCandidate] = []
        base_id = handoff_pipeline.next_handoff_id(store)
        seen: set[tuple[str, str, str | None]] = set()
        for item in self.evidence.to_list():
            observations = item.get("observations", []) or []
            step = item.get("step", {}) or {}
            stdout = str(item.get("stdout", "") or "")
            route, method, parameter = handoff_pipeline.request_surface(step, target)
            evidence_id = str(item.get("evidence_id", "unknown"))
            for signal in handoff_pipeline.candidate_signal_from_observations(step=step, observations=observations, stdout=stdout):
                vuln_class = str(signal.get("class", "Other"))
                key = (vuln_class, str(route), parameter)
                if key in seen:
                    continue
                seen.add(key)
                confidence = float(signal.get("confidence", 0.5) or 0.5)
                finding_id = handoff_pipeline.handoff_id_at(base_id, len(candidates))
                missing = list(signal.get("missing", [])) or ["baseline request/response", "safe test request/response", "response diff"]
                candidates.append(
                    FindingCandidate(
                        id=finding_id,
                        target_type=handoff_pipeline.handoff_target_type(target),
                        target=target,
                        scope_status="in_scope",
                        confidence=confidence,
                        risk_guess=handoff_pipeline.risk_from_confidence(confidence),
                        vuln_class=vuln_class,
                        affected_surface=AffectedSurface(
                            route=route,
                            method=method,
                            parameter=parameter or "unknown",
                            auth_required="unknown",
                            trigger_condition=str(signal.get("summary", "unknown")),
                        ),
                        data_flow=DataFlow(
                            source=FlowEndpoint(type="request_or_tool_output", location=str(step.get("tool", "unknown"))),
                            sanitizer=FlowSanitizer(present="unknown", name=None, sufficient="unknown"),
                            sink=FlowEndpoint(type=vuln_class, location=str(signal.get("summary", "unknown"))),
                        ),
                        security_controls=SecurityControls(),
                        evidence=[
                            EvidenceRef(
                                id=evidence_id,
                                type="tool_output",
                                summary=str(signal.get("summary", "unknown")),
                                path=None,
                                line_start=None,
                                line_end=None,
                            )
                        ],
                        why_vulnerable=str(signal.get("why", "Observation suggests a vulnerability candidate; validation must confirm exploitability.")),
                        why_false_positive="Tool output or response marker may be a weak signal without a safe reproduction.",
                        missing_evidence=missing,
                        validation_questions=[
                            "Does the evidence support exploitability, or only a suspicious signal?",
                            "What exact conditions are required for a harmless PoC?",
                        ],
                        recommended_next_checks=[
                            "Collect baseline/test/diff evidence with a harmless marker.",
                            "Verify scope and safety constraints before any PoC.",
                        ],
                        do_not_do=[
                            "Do not extract credentials or secrets.",
                            "Do not use destructive payloads.",
                            "Do not perform mass scanning.",
                        ],
                    )
                )
        return candidates

    def _execute_handoff_poc(
        self,
        candidate: FindingCandidate,
        plan: PocPlan,
        store: HandoffStore,
        wargame_mode: bool,
    ) -> PocResult:
        manifest = load_tools_manifest()
        target_host = urlparse(candidate.target if "://" in candidate.target else f"http://{candidate.target}").hostname
        exact_scope = [target_host] if target_host else []
        evidence_dir = store.get_finding_dir(candidate.id) / "evidence"
        source_ids = {ref.id for ref in candidate.evidence}
        source_evidence = [item for item in self.evidence.to_list() if str(item.get("evidence_id")) in source_ids]
        source_observations = [
            observation
            for item in source_evidence
            for observation in (item.get("observations", []) or [])
        ]
        source_signals = [
            f"source:{signal}"
            for signal in confirmation_signals(plan.vuln_class, {"observations": source_observations})
        ]
        baseline: dict = {"exit_code": 0, "stdout": "Class-specific runner captures its own baseline."}
        test: dict = {}
        oob_listener: OOBListener | OOBPollClient | None = None

        if plan.execution_tool == "http_request":
            baseline_url = handoff_pipeline.url_from_get_request(plan.baseline_request, candidate.target)
            test_url = handoff_pipeline.url_from_get_request(plan.test_request, candidate.target)
            baseline_step = {
                "tool": "http_request",
                "target": candidate.target,
                "params": {"method": "GET", "url": baseline_url},
                "scope_allowlist": exact_scope,
                "time_based": True,
            }
            test_step = {
                "tool": "http_request",
                "target": candidate.target,
                "params": {"method": "GET", "url": test_url},
                "scope_allowlist": exact_scope,
                "time_based": True,
            }
            baseline = self.runtime.execute(baseline_step, manifest)
            test = self.runtime.execute(test_step, manifest)
        else:
            execution_params = dict(plan.execution_params)
            if plan.execution_tool == "dom_xss_probe":
                execution_params["screenshot_path"] = str(evidence_dir / "browser_execution.png")
            test_step = {
                "tool": plan.execution_tool,
                "target": candidate.target,
                "params": execution_params,
                "scope_allowlist": exact_scope,
                "time_based": True,
            }
            if plan.execution_tool == "oob_probe":
                oob_listener, oob_base_url = self._start_oob_listener()
                if oob_base_url:
                    test_step["oob_base_url"] = oob_base_url
                else:
                    test = {
                        "runner": "builtin",
                        "exit_code": 2,
                        "stdout": "",
                        "stderr": "OOB proof requires exploit profile and a reachable authorized collaborator.",
                        "observations": [],
                    }
            if not test:
                test = self.runtime.execute(test_step, manifest)

            if oob_listener is not None:
                probes = [
                    obs
                    for obs in test.get("observations", []) or []
                    if str(obs.get("type", "")) == "oob_probe"
                ]
                tokens = [str(obs.get("token", "")) for obs in probes if obs.get("token")]
                received: set[str] = set()
                for _ in range(10):
                    received = oob_listener.received_tokens(tokens)
                    if received:
                        break
                    time.sleep(0.1)
                findings = build_oob_findings(probes, received)
                test.setdefault("observations", []).extend(
                    _oob_finding_observation(finding) for finding in findings
                )
                test["poc_evidence"] = {
                    **dict(test.get("poc_evidence", {}) or {}),
                    "oob_received_tokens": sorted(received),
                    "oob_interactions": [
                        {
                            "timestamp": hit.ts,
                            "method": hit.method,
                            "path": hit.path,
                            "host": hit.host,
                            "remote": hit.remote,
                            "user_agent": hit.user_agent,
                        }
                        for hit in oob_listener.interactions()
                    ],
                }
                oob_listener.stop()

        baseline_stdout = redact_poc_text(baseline.get("stdout", "") or "")
        test_stdout = redact_poc_text(test.get("stdout", "") or "")
        diff = "\n".join(
            difflib.unified_diff(
                baseline_stdout.splitlines(),
                test_stdout.splitlines(),
                fromfile="baseline",
                tofile="test",
                lineterm="",
            )
        )
        fresh_signals = confirmation_signals(plan.vuln_class, test)
        observed_signals = list(dict.fromkeys(fresh_signals + source_signals))
        marker_seen = plan.execution_tool == "http_request" and plan.marker in test_stdout
        raw_test_stdout = str(test.get("stdout", "") or "")
        flag_seen = "flag{" in raw_test_stdout.lower()
        if observed_signals or (wargame_mode and flag_seen):
            result_status = "confirmed"
            confidence = max(candidate.confidence, 0.8)
        elif marker_seen:
            result_status = "inconclusive"
            confidence = max(candidate.confidence, 0.5)
        elif int(test.get("exit_code", 1) or 1) != 0:
            result_status = "blocked"
            confidence = 0.0
        else:
            result_status = "not_reproduced"
            confidence = 0.3
        evidence_files = {
            "request_baseline.http": redact_poc_text(plan.baseline_request),
            "response_baseline.txt": baseline_stdout,
            "request_test.http": redact_poc_text(plan.test_request),
            "response_test.txt": test_stdout,
            "diff.txt": diff,
            "tool_observations.json": dumps_redacted_json(test.get("observations", []) or []),
        }
        poc_evidence = dict(test.get("poc_evidence", {}) or {})
        structured_proof = {
            key: value
            for key, value in poc_evidence.items()
            if key not in {"console", "dom", "screenshot_path"}
        }
        if structured_proof:
            evidence_files["class_proof.json"] = dumps_redacted_json(structured_proof)
        if poc_evidence:
            evidence_files["session.sanitized.har"] = dumps_sanitized_har(
                baseline_request=plan.baseline_request,
                test_request=plan.test_request,
                poc_evidence=poc_evidence,
            )
        if poc_evidence.get("console"):
            evidence_files["browser_console.txt"] = redact_poc_text("\n".join(poc_evidence["console"]))
        if poc_evidence.get("dom"):
            evidence_files["browser_dom.html"] = redact_poc_text(poc_evidence["dom"])
        evidence_files["source_evidence.json"] = dumps_redacted_json(source_evidence)
        evidence_refs = handoff_pipeline.write_poc_evidence_files(
            store=store,
            finding_id=candidate.id,
            files=evidence_files,
        )
        screenshot_path = str(poc_evidence.get("screenshot_path", "") or "")
        screenshot_redaction: dict = {}
        if screenshot_path and Path(screenshot_path).is_file():
            redacted_path = evidence_dir / "browser_execution.redacted.png"
            screenshot_redaction = redact_screenshot(screenshot_path, redacted_path)
            redaction_metadata = evidence_dir / "screenshot_redaction.json"
            write_text(str(redaction_metadata), dumps_redacted_json(screenshot_redaction))
            evidence_refs.append(str(redaction_metadata))
            if screenshot_redaction.get("status") == "redacted" and redacted_path.is_file():
                evidence_refs.append(str(redacted_path))
            else:
                evidence_refs.append(screenshot_path)

        impact_by_class = {
            "XSS": ImpactAnalysis(
                confidentiality="Victim-origin data access is possible; this PoC did not extract data.",
                integrity="JavaScript executed in the target origin.",
                availability="Not tested.",
                required_privilege="Depends on the affected page.",
                user_interaction="Victim must render the affected page or content.",
                attack_complexity="low" if result_status == "confirmed" else "unknown",
            ),
            "SQLi": ImpactAnalysis(
                confidentiality="Database predicates may be inferred; no records were extracted.",
                integrity="Potential database query manipulation; not tested destructively.",
                availability="Not tested.",
                required_privilege="Depends on endpoint authentication.",
                user_interaction="none",
                attack_complexity="low" if result_status == "confirmed" else "unknown",
            ),
            "SSRF": ImpactAnalysis(
                confidentiality="Server-side network reachability was tested only against an authorized callback.",
                integrity="Not tested.",
                availability="Not tested.",
                required_privilege="Depends on endpoint authentication.",
                user_interaction="none",
                attack_complexity="low" if result_status == "confirmed" else "unknown",
            ),
            "IDOR": ImpactAnalysis(
                confidentiality="Another identity may access an object it does not own.",
                integrity="Cross-user modification was not tested.",
                availability="Not tested.",
                required_privilege="A separate test identity may be required.",
                user_interaction="none",
                attack_complexity="low" if result_status == "confirmed" else "unknown",
            ),
        }
        fixes_by_class = {
            "XSS": ["Apply context-aware output encoding and enforce a restrictive Content Security Policy."],
            "SQLi": ["Use parameterized queries and typed server-side input validation."],
            "SSRF": ["Allowlist outbound destinations and block private, link-local, and metadata address ranges after DNS resolution."],
            "IDOR": ["Enforce object-level authorization on every request using the authenticated subject."],
            "AuthZ": ["Enforce server-side authorization for every protected action and object."],
            "SSTI": ["Do not render untrusted input as a template; use data-only template variables and sandboxing."],
            "NoSQLi": ["Reject operator-shaped input and construct typed database filters server-side."],
        }
        return PocResult(
            id=f"{candidate.id}-POC-RESULT",
            finding_id=candidate.id,
            result=result_status,
            confidence=confidence,
            risk=plan.risk,
            result_summary=(
                (
                    f"Class-specific proof succeeded via {plan.proof_strategy}."
                    if fresh_signals or marker_seen or (wargame_mode and flag_seen)
                    else f"Existing deterministic {plan.proof_strategy} evidence remains confirmed; the fresh bounded replay did not replace it."
                )
                if result_status == "confirmed"
                else "The harmless marker was observed, but marker reflection alone does not prove the claimed vulnerability."
                if result_status == "inconclusive" and marker_seen
                else f"The {plan.proof_strategy} PoC did not produce its deterministic success signal."
            ),
            test_context=TestContext(
                target=candidate.target,
                environment="authorized wargame environment" if wargame_mode else "authorized test environment",
                timestamp=utc_now_iso(),
                auth_context="unknown",
                test_account_role=None,
                version=None,
                tool_used=plan.execution_tool,
            ),
            baseline_observation=BaselineObservation(
                request=plan.baseline_request,
                response_summary=baseline_stdout[:1000] or "empty response",
            ),
            test_observation=TestObservation(
                request=plan.test_request,
                response_summary=test_stdout[:1000] or "empty response",
                marker_location=(
                    "browser execution / deterministic observation"
                    if observed_signals
                    else "body" if marker_seen or flag_seen else None
                ),
            ),
            diff=diff or "no response diff",
            evidence_refs=evidence_refs,
            impact_analysis=impact_by_class.get(plan.vuln_class, ImpactAnalysis(
                confidentiality="flag capture" if flag_seen else "unknown",
                integrity="unknown",
                availability="unknown",
                required_privilege="unknown",
                user_interaction="none",
                attack_complexity="low" if result_status == "confirmed" else "unknown",
            )),
            limitations=(
                [
                    "No sensitive records, credentials, destructive actions, or persistence were used for confirmation.",
                    *( ["Confirmation relies on preserved source evidence because the fresh bounded replay did not independently confirm."] if source_signals and not fresh_signals and not marker_seen else [] ),
                    *( ["Screenshot OCR redaction was unavailable; manually review the retained local screenshot before submission."] if screenshot_redaction.get("status") == "unavailable" else [] ),
                ]
                if result_status == "confirmed"
                else [f"The bounded {plan.proof_strategy} proof did not reproduce the expected behavior."]
            ),
            recommended_fix=fixes_by_class.get(plan.vuln_class, ["Fix the validated root cause and add regression coverage."]),
            next_steps=["Review redaction and screenshots, then submit the generated bug-bounty report with its evidence bundle."],
            proof_type=plan.proof_strategy,
            observed_signals=observed_signals or (["marker:body"] if marker_seen else []),
            reproduction_commands=plan.reproduction_commands,
        )

    def _write_handoff_artifacts(
        self,
        target: str,
        verification: dict,
        handoff_dir: str | Path,
        no_auto_poc: bool,
        wargame_mode: bool = False,
    ) -> list[dict]:
        store = HandoffStore(root=Path(handoff_dir))
        validator = HandoffValidator()
        saved: list[dict] = []
        for candidate in self._extract_handoff_candidates(target=target, store=store):
            candidate_check = validator.check_candidate_for_validation(candidate)
            if candidate_check.status == ValidationStatus.INVALID:
                saved.append({"id": candidate.id, "status": candidate_check.status.value, "reason": candidate_check.reason})
                continue
            candidate_path = store.save_candidate(candidate)
            decision = handoff_pipeline.validation_decision_from_verification(candidate, verification)
            validation_path = store.save_validation(decision)
            gate = validator.check_poc_allowed(candidate, decision, wargame_mode=wargame_mode)
            item = {
                "id": candidate.id,
                "vuln_class": candidate.vuln_class,
                "target": candidate.target,
                "method": candidate.affected_surface.method,
                "parameter": candidate.affected_surface.parameter,
                "candidate": str(candidate_path),
                "validation": str(validation_path),
                "poc_gate": gate.status.value,
                "poc_gate_reason": gate.reason,
                "warnings": gate.warnings,
            }
            if gate.allowed:
                plan = handoff_pipeline.poc_plan_from_decision(candidate, decision, evidence=self.evidence)
                item["poc_plan"] = str(store.save_poc_plan(plan))
                if not no_auto_poc:
                    result = self._execute_handoff_poc(candidate, plan, store, wargame_mode=wargame_mode)
                    item.update(handoff_pipeline.write_bug_bounty_artifacts(store, candidate, decision, plan, result))
                    item["poc_result"] = str(store.save_poc_result(result))
                    item["poc_status"] = result.result
                    item["poc_confidence"] = result.confidence
                    item["proof_type"] = result.proof_type
            saved.append(item)
        if saved:
            index_paths = write_submission_index(store.root, saved)
            for item in saved:
                item.update(index_paths)
        return saved

    def _verification_feedback_steps(
        self,
        target: str,
        verification: dict,
        completed_tools: set[str],
        pending_tools: set[str],
        scan_mode: str,
        force: bool,
        operator_instruction: str = "",
    ) -> list[dict]:
        if not self._verification_llm_configured():
            return []
        handoff = self._verification_handoff_payload(verification)
        instruction = (
            self._verification_followup_instruction(verification)
            + "\n\nVERIFICATION_HANDOFF_JSON:\n"
            + json.dumps(handoff, ensure_ascii=True)
        )
        if str(operator_instruction or "").strip():
            instruction += "\n\nLive operator update:\n" + str(operator_instruction).strip()
        pseudo_step = {"tool": "verification_feedback", "target": target, "params": {}}
        pseudo_result = {
            "exit_code": 0,
            "stdout": json.dumps(
                {
                    "verdict": verification.get("verdict"),
                    "score": verification.get("final_score"),
                    "reason": verification.get("reason", ""),
                    "next_actions": verification.get("next_actions", []),
                    "candidate_assessments": verification.get("candidate_assessments", []),
                    "probe_recommendations": verification.get("probe_recommendations", []),
                    "handoff": handoff,
                },
                ensure_ascii=True,
            ),
            "stderr": "",
        }
        return self.planner.self_correct(
            step=pseudo_step,
            result=pseudo_result,
            observations=[],
            profile=self.profile,
            completed_tools=completed_tools,
            pending_tools=pending_tools,
            scan_mode=scan_mode,
            instruction=instruction,
            force=force,
        )

    @staticmethod
    def _should_continue_from_verification(verification: dict, loop_index: int) -> bool:
        if loop_index >= SAGECoreOrchestrator._verification_driven_max_loops():
            return False
        if str(verification.get("verdict", "")).strip().lower() == "pass":
            return False
        next_actions = verification.get("next_actions", []) or []
        probe_recommendations = verification.get("probe_recommendations", []) or []
        return any(str(item).strip() for item in next_actions) or any(
            isinstance(item, dict) and str(item.get("goal", "") or "").strip()
            for item in probe_recommendations
        )

    @staticmethod
    def _summarize_run_logs(run_logs: list[dict]) -> str:
        total = len(run_logs)
        failures = sum(1 for item in run_logs if int(item.get("exit_code", 0)) != 0)
        by_tool: dict[str, dict[str, int]] = {}
        for item in run_logs:
            tool = item.get("tool", "unknown")
            stat = by_tool.setdefault(tool, {"runs": 0, "failures": 0})
            stat["runs"] += 1
            if int(item.get("exit_code", 0)) != 0:
                stat["failures"] += 1
        lines = [
            "# RunLog Summary",
            f"- total_steps: {total}",
            f"- failed_steps: {failures}",
            "",
            "## Per Tool",
        ]
        for tool, stat in sorted(by_tool.items()):
            lines.append(f"- {tool}: runs={stat['runs']} failures={stat['failures']}")
        return "\n".join(lines)

    def _load_resume_state(self, snapshot_path: Path) -> tuple[deque, list[dict]]:
        data = json.loads(read_text(str(snapshot_path)))
        self.kg.nodes = data.get("kg", {}).get("nodes", {})
        self.kg.edges = data.get("kg", {}).get("edges", [])
        self.evidence.items = data.get("evidence", [])
        self.evidence.claims = data.get("claims", [])
        self.planner._retry_count = data.get("planner_retry_count", {})
        self.scheduler.tool_health = data.get("tool_health", {})
        remaining = data.get("remaining_plan", [])
        run_logs = data.get("run_logs", [])
        return deque(remaining), run_logs

    def _write_snapshot(
        self,
        snapshot_path: Path,
        remaining_plan: deque,
        run_logs: list[dict],
        status: str,
    ) -> None:
        payload = {
            "status": status,
            "remaining_plan": list(remaining_plan),
            "run_logs": run_logs,
            "kg": self.kg.to_dict(),
            "evidence": self.evidence.to_list(),
            "claims": self.evidence.claims_list(),
            "planner_retry_count": self.planner._retry_count,
            "tool_health": self.scheduler.tool_health,
        }
        write_text(str(snapshot_path), json.dumps(payload, ensure_ascii=True))

    def _analysis_revision(self) -> tuple[int, int, int, int]:
        """Cheap invalidation token for candidate/report/verification reuse."""
        return (
            len(self.evidence.items),
            len(self.evidence.claims),
            len(self.kg.nodes),
            len(self.kg.edges),
        )

    def _verification_judge(self, max_candidates: int | None = None):
        # Construct without kwargs so lightweight test/integration stubs remain compatible.
        judge = VerificationJudge()
        if hasattr(judge, "budget"):
            judge.budget = self.llm_usage_budget
        if hasattr(judge, "usage_ledger"):
            judge.usage_ledger = self.llm_usage_ledger
        if hasattr(judge, "max_candidates"):
            judge.max_candidates = max_candidates
        return judge

    def _build_candidates_report_and_verify(
        self,
        target: str,
        budget: CandidateCRSBudget,
        out_dir: Path,
        *,
        verification_enabled: bool = True,
    ) -> tuple[CandidateQueue, str, dict]:
        """Build the candidate queue, write candidate/offline artifacts, and run verification.

        Shared by the mid-loop verification checkpoint and the final finalize pass so both
        paths stay identical. Returns the candidate queue, the markdown report body, and the
        verification result.
        """
        candidate_queue = CandidateQueue.from_evidence(
            target=target,
            evidence=self.evidence,
            limit=budget.max_candidates,
        )
        report_md = build_markdown_report(
            target=target,
            kg=self.kg,
            evidence=self.evidence,
            candidates=candidate_queue.to_dict().get("candidates", []),
        )
        write_text(
            str(out_dir / "candidates.json"),
            json.dumps(
                {
                    "mode": "candidate_driven_crs",
                    "budget": budget.to_dict(),
                    **candidate_queue.to_dict(),
                },
                ensure_ascii=True,
            ),
        )
        offline_focus = build_offline_focus_bundle(
            target=target, evidence=self.evidence, max_candidates=budget.max_candidates
        )
        write_text(str(out_dir / "offline_focus.json"), json.dumps(offline_focus, ensure_ascii=True))
        write_candidate_files(offline_focus, out_dir)
        self._write_untested_candidates(out_dir)
        if verification_enabled:
            verification = self._verification_judge(budget.max_candidates).evaluate(
                target=target,
                profile=self.profile,
                report_md=report_md,
                evidence=self.evidence,
                kg=self.kg,
            )
        else:
            verification = {
                "judge_mode": "skipped",
                "verdict": "not_run",
                "final_score": 0,
                "reason": "Verification deferred for context-only analysis.",
                "next_actions": [],
                "confirmations": [],
            }
        # The verifier consumes the evidence-led draft above. Re-render once with its
        # bounded judgment so report.md is the single human-readable assessment rather
        # than forcing reviewers to correlate a separate verification file by hand.
        report_md = build_markdown_report(
            target=target,
            kg=self.kg,
            evidence=self.evidence,
            candidates=candidate_queue.to_dict().get("candidates", []),
            verification=verification,
        )
        return candidate_queue, report_md, verification

    @staticmethod
    def _candidate_id(point: dict) -> str:
        key = f"{point.get('url', '')}|{point.get('param', '')}|{point.get('location', '')}"
        return "cand-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:10]

    def _write_untested_candidates(self, out_dir: Path) -> None:
        """Stage 1 of staged verification: under --passive-only, the planner accumulates
        discovered-but-untested injection points (``self.planner.pending_candidates``) instead
        of building active-probe steps for them. Triage them in one batched LLM pass (or a
        cheap untriaged fallback) and write them out for a human to pick from before a stage-3
        ``--only-candidates`` run actively probes just the selected ones.
        """
        points = list(getattr(self.planner, "pending_candidates", []) or [])
        if not points:
            return
        client = None
        if getattr(self.planner, "_llm_usable", None) is not False:
            planner_clients = getattr(self.planner, "_planner_clients", None)
            if callable(planner_clients):
                try:
                    client = planner_clients()[0][1]
                except Exception:
                    client = None
        annotated = triage_candidates(points, client=client)
        for entry in annotated:
            entry["candidate_id"] = self._candidate_id(entry)
        write_text(
            str(out_dir / "candidates_untested.json"),
            json.dumps({"candidates": annotated}, ensure_ascii=True),
        )

    def _plan_from_selected_candidates(
        self, *, candidates_file: str, only_candidates: list[str],
    ) -> tuple[deque, list[dict]]:
        """Stage 3 of staged verification: build a plan directly from a prior
        ``--passive-only`` run's untested-candidate file, filtered to the operator-selected
        ids. Skips crawling/discovery entirely — only the selected injection points become
        active-probe steps, via the same ``build_injection_probe_steps`` choke point normal
        exploration uses, so every downstream scorer/confirmation path is untouched.
        """
        data = json.loads(read_text(str(candidates_file)))
        entries = data.get("candidates", data) if isinstance(data, dict) else data
        wanted = set(only_candidates)
        points = [
            {key: entry[key] for key in ("url", "param", "location", "method", "baseline_value") if key in entry}
            for entry in (entries or [])
            if isinstance(entry, dict) and str(entry.get("candidate_id", "")) in wanted
        ]
        steps_by_family = planner_probe_steps.build_injection_probe_steps(
            profile=self.profile,
            tags=set(),
            injection_points=points,
            completed=set(),
            pending=set(),
        )
        plan: list[dict] = []
        for family_steps in steps_by_family.values():
            plan.extend(family_steps)
        plan = self.scheduler.schedule(plan, profile=self.profile)
        return deque(plan), []

    def _bootstrap_or_resume_plan(
        self,
        *,
        target: str,
        cfg: RunConfig,
        snapshot_path: Path,
    ) -> tuple[deque, list[dict]]:
        """Load a resumable plan from a snapshot, or bootstrap a fresh plan from the scenario."""
        log = get_logger(__name__)
        if cfg.resume and snapshot_path.exists():
            plan, run_logs = self._load_resume_state(snapshot_path=snapshot_path)
            log.info("session_resumed", extra={"remaining_steps": len(plan)})
            return plan, run_logs
        planned = self.planner.bootstrap_plan(
            target=target,
            scenario=cfg.scenario,
            scan_mode=cfg.scan_mode,
            instruction=cfg.instruction,
            profile=self.profile,
            force=cfg.force,
            kg=self.kg,
        )
        if cfg.allow_dangerous_browser_actions and not any(
            str(step.get("tool", "")) == "browser_visit" for step in planned
        ):
            planned.insert(
                0,
                {
                    "tool": "browser_visit",
                    "target": target,
                    "params": {"path": "/"},
                    "time_based": True,
                },
            )
        browser_runner = getattr(self.runtime, "browser", None)
        browser_identity = str(getattr(browser_runner, "default_identity", "") or "").strip()
        if browser_identity:
            crawl_limits = _SCAN_MODE_CRAWL_LIMITS
            (
                max_pages,
                max_menu_clicks,
                max_button_clicks,
                max_stateful_clicks,
                max_templates,
            ) = crawl_limits.get(
                cfg.scan_mode,
                crawl_limits["balanced"],
            )
            if not any(str(step.get("tool", "")) == "browser_visit" for step in planned):
                planned.insert(
                    0,
                    {
                        "tool": "browser_visit",
                        "target": target,
                        "params": {"path": "/"},
                        "time_based": True,
                    },
                )
            for browser_step in planned:
                if str(browser_step.get("tool", "")) != "browser_visit":
                    continue
                params = browser_step.setdefault("params", {})
                if not isinstance(params, dict):
                    continue
                params.setdefault("identity", browser_identity)
                params.setdefault("authenticated_crawl", True)
                params.setdefault("max_pages", max_pages)
                params.setdefault("max_menu_clicks", max_menu_clicks)
                params.setdefault("max_button_clicks", max_button_clicks)
                params.setdefault("max_stateful_clicks", max_stateful_clicks)
                params.setdefault("max_request_templates", max_templates)
                browser_step.setdefault("planner_source", "authenticated_browser")
                browser_step.setdefault(
                    "planner_rationale",
                    "bounded post-login navigation and same-origin request capture",
                )
            # Authenticated UI discovery has the highest surface-expansion value and should
            # happen before broad unauthenticated wordlists/spec probing consume the budget.
            planned = [
                *[step for step in planned if str(step.get("tool", "")) == "browser_visit"],
                *[step for step in planned if str(step.get("tool", "")) != "browser_visit"],
            ]

        if cfg.allow_dangerous_browser_actions:
            for browser_step in planned:
                if str(browser_step.get("tool", "")) != "browser_visit":
                    continue
                params = browser_step.setdefault("params", {})
                if not isinstance(params, dict):
                    continue
                params["allow_dangerous_actions"] = True
                params["max_dangerous_clicks"] = max(
                    1,
                    min(int(cfg.max_dangerous_browser_clicks or 1), 20),
                )
                params["max_button_clicks"] = max(
                    int(params.get("max_button_clicks", 0) or 0),
                    params["max_dangerous_clicks"] + 8,
                )
                params["authenticated_crawl"] = True
                browser_step["planner_source"] = "operator_authorized_browser_actions"
                browser_step["planner_rationale"] = (
                    "operator explicitly authorized bounded destructive UI actions"
                )

        # Requests observed while the operator used the visible login window may not fire
        # again during the headless crawl. Convert their memory-only templates to opaque
        # replay/probe steps now; no URL values, bodies, headers or credentials enter the plan.
        runtime_http = getattr(self.runtime, "http", None)
        in_memory_templates = getattr(runtime_http, "request_templates", {})
        browser_templates = sorted(
            (
                template
                for template in in_memory_templates.values()
                if isinstance(template, dict) and str(template.get("source", "")) == "browser"
            ),
            key=lambda template: int(template.get("sequence", 0) or 0),
        )
        template_limit = _SCAN_MODE_CAPTURED_TEMPLATE_LIMITS.get(cfg.scan_mode, 8)
        point_limit = _SCAN_MODE_CAPTURED_POINT_LIMITS.get(cfg.scan_mode, 5)
        passive_only = os.environ.get("SAGE_PASSIVE_ONLY", "").strip().lower() in {
            "1", "true", "yes", "on",
        }
        captured_steps: list[dict] = []
        captured_points = 0
        for template in browser_templates[:template_limit]:
            template_id = str(template.get("template_id", "") or "")
            method = str(template.get("method", "GET") or "GET").upper()
            replayable = bool(template.get("replayable", False))
            active_safe = bool(template.get("active_safe", False))
            if not template_id:
                continue
            if replayable:
                captured_steps.append(
                    {
                        "tool": "http_request",
                        "target": target,
                        "params": {"template_id": template_id, "method": method},
                        "time_based": True,
                        "planner_source": "interactive_login_traffic",
                        "planner_rationale": "replay same-origin login-browser request in capture order",
                    }
                )
            if (
                not passive_only
                and self.profile in {"normal", "exploit"}
                and cfg.identities
                and bool(template.get("expected_private", False))
                and (replayable or active_safe)
            ):
                captured_steps.append(
                    _authz_probe_step(
                        target,
                        template_id,
                        method,
                        "interactive_login_traffic",
                        "replay login-browser request as configured identities and anonymous",
                        {"expected_private": True},
                    )
                )
            if passive_only or self.profile not in {"normal", "exploit"} or not active_safe:
                continue
            for point in template.get("injection_points", []) or []:
                if captured_points >= point_limit or not isinstance(point, dict):
                    break
                name = str(point.get("name", "") or "")
                location = str(point.get("location", "") or "")
                path = list(point.get("path", []) or [name])
                if not name or location not in {"query", "data", "json", "path"}:
                    continue
                captured_steps.append(
                    _differential_probe_step(
                        target,
                        template_id,
                        method,
                        name,
                        path,
                        location,
                        "interactive_login_traffic",
                        f"bounded probe of login-browser {location} field {name!r}",
                    )
                )
                captured_points += 1
        if captured_steps:
            browser_prefix = [
                step for step in planned if str(step.get("tool", "")) == "browser_visit"
            ]
            remaining = [
                step for step in planned if str(step.get("tool", "")) != "browser_visit"
            ]
            planned = browser_prefix + captured_steps + remaining
        if cfg.imported_request:
            template_id = str(cfg.imported_request.get("template_id", "") or "")
            template_method = str(cfg.imported_request.get("method", "GET") or "GET").upper()
            points = [
                item
                for item in cfg.imported_request.get("injection_points", []) or []
                if isinstance(item, dict)
            ]
            point_limit = _SCAN_MODE_IMPORTED_POINT_LIMITS.get(cfg.scan_mode, 8)
            imported_steps: list[dict] = [
                {
                    "tool": "http_request",
                    "target": target,
                    "params": {"template_id": template_id, "method": template_method},
                    "time_based": True,
                    "planner_source": "operator_import",
                    "planner_rationale": "replay the operator-captured request without persisting credentials",
                }
            ]
            for point in points[:point_limit]:
                name = str(point.get("name", "") or "")
                location = str(point.get("location", "") or "")
                path = list(point.get("path", []) or [name])
                if not name or location not in {"query", "data", "json", "path", "header"}:
                    continue
                imported_steps.append(
                    _differential_probe_step(
                        target,
                        template_id,
                        template_method,
                        name,
                        path,
                        location,
                        "operator_import",
                        f"bounded imported-request differential probe at {location}:{name}",
                    )
                )
            id_points = [
                point
                for point in points
                if str(point.get("location", "")) == "path"
                or str(point.get("name", "")).lower() in getattr(self.runtime.http, "_ID_PARAM_NAMES", set())
                or str(point.get("name", "")).lower().endswith(("id", "_id"))
            ]
            if cfg.identities and id_points:
                imported_steps.append(
                    _authz_probe_step(
                        target,
                        template_id,
                        template_method,
                        "operator_import",
                        "replay the captured object request across operator-owned identities and anonymous",
                        {"param": str(id_points[0].get("name", "id"))},
                    )
                )
            url_points = [point for point in points if is_urlish_parameter(str(point.get("name", "")))]
            if self.profile == "exploit" and url_points:
                point = url_points[0]
                imported_steps.append(
                    {
                        "tool": "oob_probe",
                        "target": target,
                        "params": {
                            "template_id": template_id,
                            "method": template_method,
                            "param": str(point.get("name", "url")),
                            "param_path": list(point.get("path", []) or [point.get("name", "url")]),
                            "location": str(point.get("location", "query")),
                            "families": ["ssrf"],
                        },
                        "time_based": True,
                        "planner_source": "operator_import",
                        "planner_rationale": "bounded SSRF callback proof for an imported URL-like field",
                    }
                )
            planned = imported_steps + planned
        planned = self.scheduler.schedule(self._dedupe_plan(planned), profile=self.profile)
        return deque(planned), []

    def _finalize_run(
        self,
        *,
        target: str,
        cfg: RunConfig,
        project_root: Path,
        target_root: Path,
        out_dir: Path,
        snapshot_path: Path,
        run_logs: list[dict],
        candidate_queue: CandidateQueue,
        report_md: str,
        final_verification: dict,
        run_metrics: dict[str, float | int],
        run_started: float,
        http_budget: HTTPRequestBudget | None = None,
    ) -> dict:
        """Write the final report/runlog/snapshot artifacts, optional handoff packets, and
        return the run result dictionary."""
        log = get_logger(__name__)
        if cfg.program_policy is not None:
            policy = cfg.program_policy
            report_md = report_md.rstrip() + "\n\n## Enforced Program Policy\n\n"
            report_md += (
                f"- In-scope rules: `{', '.join(policy.in_scope) or 'target-only default'}`\n"
                f"- Allowed URL patterns: `{', '.join(policy.allowed_url_patterns) or 'all in-scope URLs'}`\n"
                f"- Excluded hosts: `{', '.join(policy.excluded_hosts) or 'none'}`\n"
                f"- Excluded URL patterns: `{', '.join(policy.excluded_url_patterns) or 'none'}`\n"
                f"- Prohibited tests: `{', '.join(policy.prohibited_test_types) or 'none'}`\n"
                f"- Hard limits: requests={policy.max_requests or 'default'}, "
                f"rps={policy.max_rps or 'default'}, "
                f"network_concurrency={policy.max_network_concurrency or 'default'}\n"
                f"- Interpretation model: `{policy.interpretation_model or 'pre-reviewed JSON'}`\n"
            )
        report_html = build_html_report(
            target=target,
            kg=self.kg,
            evidence=self.evidence,
            candidates=candidate_queue.to_dict().get("candidates", []),
            report_md=report_md,
        )
        candidates_path = out_dir / "candidates.json"
        offline_focus_path = out_dir / "offline_focus.json"
        handoff_artifacts = (
            self._write_handoff_artifacts(
                target=target,
                verification=final_verification,
                handoff_dir=cfg.handoff_dir,
                no_auto_poc=cfg.no_auto_poc,
                wargame_mode=cfg.wargame_mode,
            )
            if cfg.handoff_enabled
            else []
        )
        md_path = out_dir / "report.md"
        html_path = out_dir / "report.html"
        runlog_path = out_dir / "runlog.json"
        runlog_summary_path = out_dir / "runlog.summary.md"
        write_text(str(md_path), report_md)
        write_text(str(html_path), report_html)
        write_text(str(runlog_path), json.dumps(run_logs, ensure_ascii=True))
        write_text(str(runlog_summary_path), self._summarize_run_logs(run_logs))
        verification_writer = getattr(VerificationJudge, "write_outputs_to_dir", None)
        verification_paths = (
            verification_writer(target=target, result=final_verification, out_dir=out_dir)
            if callable(verification_writer)
            else {"json": "", "markdown": ""}
        )
        self._write_snapshot(snapshot_path=snapshot_path, remaining_plan=deque(), run_logs=run_logs, status="completed")
        total_run_ms = (time.perf_counter() - run_started) * 1000.0

        def percentile(values: list[float], ratio: float) -> float:
            if not values:
                return 0.0
            ordered = sorted(values)
            index = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * ratio))))
            return round(ordered[index], 3)

        runner_values = [float(item.get("runner_ms", 0.0) or 0.0) for item in run_logs]
        planner_values = [float(item.get("planner_ms", 0.0) or 0.0) for item in run_logs]
        queue_values = [float(item.get("queue_wait_ms", 0.0) or 0.0) for item in run_logs]
        metrics = {
            **run_metrics,
            "total_run_ms": round(total_run_ms, 3),
            "steps": len(run_logs),
            "failed_steps": sum(1 for item in run_logs if int(item.get("exit_code", 0) or 0) != 0),
            "cache_hits": sum(1 for item in run_logs if bool(item.get("cached", False))),
            "runner_ms_p50": percentile(runner_values, 0.50),
            "runner_ms_p95": percentile(runner_values, 0.95),
            "planner_ms_p50": percentile(planner_values, 0.50),
            "planner_ms_p95": percentile(planner_values, 0.95),
            "queue_wait_ms_p50": percentile(queue_values, 0.50),
            "queue_wait_ms_p95": percentile(queue_values, 0.95),
            "llm": self.llm_usage_budget.to_dict() if self.llm_usage_budget is not None else {},
            "llm_usage": self.llm_usage_ledger.summary() if self.llm_usage_ledger is not None else {},
        }
        if http_budget is not None:
            request_budget_metrics = http_budget.to_dict()
            metrics["request_budget"] = request_budget_metrics
            metrics["request_count"] = request_budget_metrics["used_requests"]
            metrics["request_count_by_channel"] = request_budget_metrics.get("requests_by_channel", {})
            metrics["request_count_exact"] = not bool(
                int(metrics.get("network_connect_tunnels", 0) or 0)
                or int(metrics.get("network_approximate_steps", 0) or 0)
                or int(metrics.get("network_tls_interception_failures", 0) or 0)
            )
        request_breakdown = getattr(getattr(self.runtime, "http", None), "request_breakdown", None)
        if callable(request_breakdown):
            metrics["request_count_by_operation"] = request_breakdown()
        try:
            metrics["artifact_bytes"] = sum(
                path.stat().st_size for path in out_dir.rglob("*") if path.is_file()
            )
        except OSError:
            metrics["artifact_bytes"] = 0
        metrics_path = out_dir / "metrics.json"
        write_text(str(metrics_path), json.dumps(metrics, indent=2, ensure_ascii=True))
        llm_usage_path = out_dir / "llm_usage.json"
        write_text(
            str(llm_usage_path),
            json.dumps(self.llm_usage_ledger.to_dict() if self.llm_usage_ledger is not None else {"summary": {}, "calls": []}, indent=2, ensure_ascii=True),
        )
        program_policy_path = ""
        if cfg.program_policy is not None:
            policy_path = out_dir / "program_policy.json"
            write_text(
                str(policy_path),
                json.dumps(cfg.program_policy.to_dict(), indent=2, ensure_ascii=False),
            )
            program_policy_path = str(policy_path)
        self._sync_latest_dir(
            target_root=target_root,
            out_dir=out_dir,
            file_names=["report.md", "report.html", "verification.json", "verification.md", "runlog.json", "runlog.summary.md", "snapshot.json", "candidates.json", "offline_focus.json", "metrics.json", "llm_usage.json", "program_policy.json", "findings"],
        )
        log.info("report_ready", extra={"markdown": str(md_path), "html": str(html_path), "bytes": len(report_md)})
        return {
            "target": target,
            "report_md": report_md,
            "report_html": report_html,
            "report_md_path": str(md_path),
            "report_html_path": str(html_path),
            "runlog_path": str(runlog_path),
            "runlog_summary_path": str(runlog_summary_path),
            "snapshot_path": str(snapshot_path),
            "candidates_path": str(candidates_path),
            "offline_focus_path": str(offline_focus_path),
            "candidate_count": len(candidate_queue.candidates),
            "project_root": str(project_root),
            "output_dir": str(out_dir),
            "target_root": str(target_root),
            "verification": final_verification,
            "verification_json_path": verification_paths["json"],
            "verification_md_path": verification_paths["markdown"],
            "handoff_artifacts": handoff_artifacts,
            "metrics": metrics,
            "metrics_path": str(metrics_path),
            "llm_usage_path": str(llm_usage_path),
            "program_policy_path": program_policy_path,
        }

    def run(
        self,
        target: str,
        force: bool = False,
        resume: bool = False,
        scenario: str = "default",
        scope_allowlist: list[str] | None = None,
        scan_mode: str = "balanced",
        instruction: str = "",
        handoff_enabled: bool = False,
        handoff_dir: str | Path = Path("artifacts") / "handoff",
        no_auto_poc: bool = False,
        wargame_mode: bool = False,
        max_candidates: int | None = None,
        llm_budget_usd: float | None = None,
        max_requests: int | None = None,
        max_rps: float | None = None,
        max_wall_time_sec: float | None = None,
        max_network_concurrency: int | None = None,
        max_retries: int | None = None,
        retry_backoff_sec: float | None = None,
        stop_on_confirmed: bool | None = None,
        identities: list[dict] | None = None,
        imported_request: dict | None = None,
        dynamic_instruction_provider: Callable[[], str] | None = None,
        verification_enabled: bool = True,
        tls_verify: bool = True,
        preseeded_findings: list[dict] | None = None,
        auto_auth: bool = False,
        auto_idor: bool = False,
        allow_dangerous_browser_actions: bool = False,
        max_dangerous_browser_clicks: int = 3,
        burp_enabled: bool = False,
        burp_approved: bool = False,
        burp_mcp_url: str = _DEFAULT_BURP_MCP_URL,
        program_policy: ProgramPolicy | None = None,
        candidates_file: str | None = None,
        only_candidates: list[str] | None = None,
    ) -> dict:
        run_started = time.perf_counter()
        if stop_on_confirmed is None:
            configured_early_stop = os.environ.get("SAGE_STOP_ON_CONFIRMED", "").strip().lower()
            stop_on_confirmed = (
                configured_early_stop in {"1", "true", "yes", "on"}
                if configured_early_stop
                else scan_mode == "quick"
            )
        cfg = RunConfig(
            force=force,
            resume=resume,
            scenario=scenario,
            scope_allowlist=list(scope_allowlist or []),
            scan_mode=scan_mode,
            instruction=instruction,
            handoff_enabled=handoff_enabled,
            handoff_dir=handoff_dir,
            no_auto_poc=no_auto_poc,
            wargame_mode=wargame_mode,
            max_candidates=max_candidates,
            llm_budget_usd=llm_budget_usd,
            max_requests=max_requests,
            max_rps=max_rps,
            max_wall_time_sec=max_wall_time_sec,
            max_network_concurrency=max_network_concurrency,
            max_retries=max_retries,
            retry_backoff_sec=retry_backoff_sec,
            stop_on_confirmed=bool(stop_on_confirmed),
            identities=list(identities or []),
            imported_request=imported_request,
            dynamic_instruction_provider=dynamic_instruction_provider,
            verification_enabled=verification_enabled,
            tls_verify=bool(tls_verify),
            allow_dangerous_browser_actions=bool(allow_dangerous_browser_actions),
            max_dangerous_browser_clicks=max(0, int(max_dangerous_browser_clicks or 0)),
            burp_enabled=bool(burp_enabled),
            burp_approved=bool(burp_approved),
            burp_mcp_url=str(burp_mcp_url or _DEFAULT_BURP_MCP_URL),
            program_policy=program_policy,
        )
        if cfg.program_policy is not None and cfg.program_policy.in_scope:
            cfg.scope_allowlist = list(cfg.program_policy.in_scope)
        if cfg.allow_dangerous_browser_actions:
            if self.profile != "exploit":
                raise RuntimeError("dangerous browser actions require the exploit profile")
            if not cfg.scope_allowlist:
                raise RuntimeError("dangerous browser actions require an explicit scope")
            if not 1 <= cfg.max_dangerous_browser_clicks <= 20:
                raise RuntimeError("dangerous browser click limit must be between 1 and 20")
        for finding in preseeded_findings or []:
            self._seed_finding(finding, target)
        budget = CandidateCRSBudget.from_env(max_candidates=max_candidates, llm_budget_usd=llm_budget_usd)
        if cfg.program_policy is not None:
            max_requests = ProgramPolicy.restrictive_limit(max_requests, cfg.program_policy.max_requests)
            max_rps = ProgramPolicy.restrictive_limit(max_rps, cfg.program_policy.max_rps)
            max_network_concurrency = ProgramPolicy.restrictive_limit(
                max_network_concurrency, cfg.program_policy.max_network_concurrency
            )
            cfg.max_requests = int(max_requests) if max_requests is not None else None
            cfg.max_rps = float(max_rps) if max_rps is not None else None
            cfg.max_network_concurrency = (
                int(max_network_concurrency) if max_network_concurrency is not None else None
            )
            policy_hint = cfg.program_policy.planner_instruction()
            cfg.instruction = f"{cfg.instruction}\n\n{policy_hint}".strip()
            instruction = cfg.instruction
        http_budget = HTTPRequestBudget.from_env(
            scan_mode=scan_mode,
            max_requests=max_requests,
            max_rps=max_rps,
            max_wall_time_sec=max_wall_time_sec,
            max_concurrency=max_network_concurrency,
            max_retries=max_retries,
            retry_backoff_sec=retry_backoff_sec,
        )
        reset_request_metrics = getattr(getattr(self.runtime, "http", None), "reset_request_metrics", None)
        if callable(reset_request_metrics):
            reset_request_metrics()
        if hasattr(self.runtime, "configure_network_budget"):
            self.runtime.configure_network_budget(http_budget)
        elif hasattr(self.runtime, "http") and hasattr(self.runtime.http, "request_budget"):
            self.runtime.http.request_budget = http_budget
        if hasattr(self.runtime, "configure_tls"):
            self.runtime.configure_tls(cfg.tls_verify)
        if hasattr(self.runtime, "configure_burp"):
            self.runtime.configure_burp(
                enabled=cfg.burp_enabled,
                approved=cfg.burp_approved,
                endpoint=cfg.burp_mcp_url,
            )
        if hasattr(self.planner, "burp_enabled"):
            self.planner.burp_enabled = bool(cfg.burp_enabled and cfg.burp_approved)
        try:
            verification_reserve = max(0, int(os.environ.get("SAGE_VERIFY_RESERVED_LLM_CALLS", "2")))
        except ValueError:
            verification_reserve = 2
        self.llm_usage_budget = LLMCallBudget(
            max_calls=budget.max_llm_calls,
            verification_reserve=verification_reserve,
        )
        self.llm_usage_ledger = LLMUsageLedger(max_cost_usd=budget.llm_budget_usd)
        planner_clients = getattr(self.planner, "_planner_clients", None)
        if callable(planner_clients):
            for role, client in planner_clients():
                if hasattr(client, "attach_usage_ledger"):
                    client.attach_usage_ledger(self.llm_usage_ledger, role)
        if hasattr(self.planner, "llm_budget"):
            self.planner.llm_budget = self.llm_usage_budget
        if hasattr(self.planner, "_llm_usable"):
            self.planner._llm_usable = None
        if hasattr(self.planner, "_secondary_llm_usable"):
            self.planner._secondary_llm_usable = None
        if hasattr(self.planner, "_agent_replans"):
            self.planner._agent_replans = 0
        if budget.max_llm_calls <= 0:
            if hasattr(self.planner, "_llm_usable"):
                self.planner._llm_usable = False
            if hasattr(self.planner, "_secondary_llm_usable"):
                self.planner._secondary_llm_usable = False
        self._configure_identities(cfg.identities)
        self._configure_browser()
        if cfg.imported_request:
            if not hasattr(self.runtime, "configure_request_template"):
                raise RuntimeError("runtime does not support imported HTTP request templates")
            self.runtime.configure_request_template(cfg.imported_request)
        log = get_logger(__name__)
        manifest = load_tools_manifest()
        session = {"target": target, "profile": self.profile}
        log.info("session_start", extra=session)
        def _effective_instruction() -> str:
            base = str(instruction or "").strip()
            if dynamic_instruction_provider is None:
                return base
            try:
                live = str(dynamic_instruction_provider() or "").strip()
            except Exception:
                return base
            if not live or live == base:
                return base
            if not base:
                return live
            return f"{base}\n\nLive operator update:\n{live}"

        configured_scope = manifest.get("settings", {}).get("safety", {}).get("allowlist", [])
        if cfg.program_policy is not None and cfg.program_policy.in_scope:
            # An interpreted program allowlist narrows the run. Operator/configured scope must
            # never silently broaden what the published program text authorized.
            final_scope = list(cfg.program_policy.in_scope)
        else:
            final_scope = list(configured_scope) + list(scope_allowlist or [])
        self._enforce_risky_scope_requirement(
            target=target,
            final_scope=final_scope,
            cfg=cfg,
        )
        parsed_target = urlparse(target if "://" in target else f"http://{target}")
        if parsed_target.scheme in {"http", "https"} and parsed_target.hostname and not final_scope:
            # A web scan without an explicit scope is restricted to its exact target host.
            # Subdomains and sibling hosts require an explicit wildcard/operator rule.
            final_scope.append(parsed_target.hostname)
        self.scope_guard.clear_dns_pins()
        if cfg.program_policy is not None:
            self.scope_guard.configure_denials(
                hosts=cfg.program_policy.excluded_hosts,
                allowed_url_patterns=cfg.program_policy.allowed_url_patterns,
                url_patterns=cfg.program_policy.excluded_url_patterns,
            )
        else:
            self.scope_guard.configure_denials()
        if hasattr(self.runtime, "configure_scope"):
            self.runtime.configure_scope(self.scope_guard)
        if not self.scope_guard.allow(target=target, allowlist=final_scope):
            target_scope = self.scope_guard.evaluate(target=target, allowlist=final_scope)
            if not target_scope.allowed:
                raise RuntimeError(f"target out of scope: {target} ({target_scope.reason})")

        # Account provisioning is network activity too, so it starts only after all hard
        # program limits, the shared scope guard, and DNS pinning are active.
        if auto_auth or auto_idor:
            self._run_autonomous_auth(
                target, final_scope, auto_auth=auto_auth, auto_idor=auto_idor
            )

        project_root = Path(__file__).resolve().parents[1]
        target_root = self._target_root_dir(project_root=project_root, target=target)
        target_root.mkdir(parents=True, exist_ok=True)
        out_dir = self._latest_run_dir(target_root) if resume else None
        if out_dir is None:
            out_dir = self._next_run_dir(target_root)
            out_dir.mkdir(parents=True, exist_ok=True)
        snapshot_path = out_dir / "snapshot.json"

        if candidates_file and only_candidates:
            plan, run_logs = self._plan_from_selected_candidates(
                candidates_file=candidates_file,
                only_candidates=only_candidates,
            )
        else:
            plan, run_logs = self._bootstrap_or_resume_plan(
                target=target,
                cfg=cfg,
                snapshot_path=snapshot_path,
            )

        state = ExecState(
            plan=plan,
            run_logs=run_logs,
            completed_tools={str(item.get("tool", "")) for item in run_logs if item.get("tool")},
            pending_tools={str(item.get("tool", "")) for item in plan if item.get("tool")},
            completed_step_signatures={
                self._step_signature(item)
                for item in run_logs
                if item.get("tool") and item.get("target") is not None
            },
            pending_step_signatures={
                self._step_signature(item) for item in plan if item.get("tool")
            },
        )

        self._write_snapshot(snapshot_path=snapshot_path, remaining_plan=state.plan, run_logs=state.run_logs, status="running")
        self._sync_latest_dir(target_root=target_root, out_dir=out_dir, file_names=["snapshot.json"])

        max_concurrency = manifest.get("settings", {}).get("safety", {}).get("max_concurrency", 3)
        verification_loop = 0
        validation_round = ValidationRound(max_rounds=max(1, self._verification_driven_max_loops() + 1))
        execution_policy = (
            ProgramPolicyGate(self.policy, cfg.program_policy)
            if cfg.program_policy is not None
            else self.policy
        )
        executor = PlanExecutor(
            kg=self.kg,
            evidence=self.evidence,
            policy=execution_policy,
            scheduler=self.scheduler,
            planner=self.planner,
            runtime=self.runtime,
            profile=self.profile,
            step_signature=self._step_signature,
            is_multi_instance_tool=self._is_multi_instance_tool,
            build_claims=self._build_claims,
            write_snapshot=self._write_snapshot,
            sync_latest_dir=self._sync_latest_dir,
            summarize_run_logs=self._summarize_run_logs,
        )

        signal_pack_names = signal_packs.packs_for(profile=self.profile, wargame=cfg.wargame_mode)
        oob_listener, oob_base_url = self._start_oob_listener()
        last_analysis: tuple[CandidateQueue, str, dict, tuple[int, int, int, int]] | None = None
        while True:
            executor.drain(
                state=state,
                cfg=cfg,
                manifest=manifest,
                max_concurrency=max_concurrency,
                final_scope=final_scope,
                signal_pack_names=signal_pack_names,
                out_dir=out_dir,
                target_root=target_root,
                snapshot_path=snapshot_path,
                effective_instruction=_effective_instruction,
                oob_base_url=oob_base_url,
            )

            analysis_started = time.perf_counter()
            candidate_queue, report_md, verification = self._build_candidates_report_and_verify(
                target=target,
                budget=budget,
                out_dir=out_dir,
                verification_enabled=cfg.verification_enabled,
            )
            state.metrics["analysis_ms"] = state.metrics.get("analysis_ms", 0) + (
                time.perf_counter() - analysis_started
            ) * 1000.0
            state.metrics["analysis_count"] = state.metrics.get("analysis_count", 0) + 1
            last_analysis = (
                candidate_queue,
                report_md,
                verification,
                self._analysis_revision(),
            )
            backtrack_hint = validation_round.review(verification)
            verification["validation_round"] = {
                "index": len(validation_round.history),
                "max_rounds": validation_round.max_rounds,
                "backtrack_hint": backtrack_hint,
            }
            if (
                http_budget.exhausted
                or not cfg.verification_enabled
                or backtrack_hint is None
                or not self._should_continue_from_verification(verification, verification_loop)
            ):
                break
            verification_loop += 1
            followup_steps = self._verification_feedback_steps(
                target=target,
                verification=verification,
                completed_tools=state.completed_tools | state.completed_step_signatures,
                pending_tools=state.pending_tools | state.pending_step_signatures,
                scan_mode=cfg.scan_mode,
                force=cfg.force,
                operator_instruction=_effective_instruction(),
            )
            followup_steps = self.scheduler.schedule(followup_steps, profile=self.profile)
            appended = 0
            for next_step in followup_steps:
                next_tool = str(next_step.get("tool", ""))
                if not next_tool:
                    continue
                next_signature = self._step_signature(next_step)
                if self._is_multi_instance_tool(next_tool):
                    if next_signature in state.completed_step_signatures or next_signature in state.pending_step_signatures:
                        continue
                else:
                    if next_tool in state.completed_tools or next_tool in state.pending_tools:
                        continue
                next_step.setdefault("planner_source", "verification_feedback")
                next_step.setdefault(
                    "planner_rationale",
                    backtrack_hint or self._verification_followup_instruction(verification),
                )
                state.plan.append(next_step)
                state.pending_tools.add(next_tool)
                state.pending_step_signatures.add(next_signature)
                appended += 1
            if appended == 0:
                break
            self._write_snapshot(snapshot_path=snapshot_path, remaining_plan=state.plan, run_logs=state.run_logs, status="running")
            self._sync_latest_dir(
                target_root=target_root,
                out_dir=out_dir,
                file_names=["snapshot.json", "runlog.json", "runlog.summary.md"],
            )

        if oob_listener is not None:
            self._correlate_oob(listener=oob_listener, target=target)
            oob_listener.stop()

        if last_analysis is not None and last_analysis[3] == self._analysis_revision():
            candidate_queue, report_md, final_verification, _ = last_analysis
        else:
            analysis_started = time.perf_counter()
            candidate_queue, report_md, final_verification = self._build_candidates_report_and_verify(
                target=target,
                budget=budget,
                out_dir=out_dir,
                verification_enabled=cfg.verification_enabled,
            )
            state.metrics["analysis_ms"] = state.metrics.get("analysis_ms", 0) + (
                time.perf_counter() - analysis_started
            ) * 1000.0
            state.metrics["analysis_count"] = state.metrics.get("analysis_count", 0) + 1
        return self._finalize_run(
            target=target,
            cfg=cfg,
            project_root=project_root,
            target_root=target_root,
            out_dir=out_dir,
            snapshot_path=snapshot_path,
            run_logs=run_logs,
            candidate_queue=candidate_queue,
            report_md=report_md,
            final_verification=final_verification,
            run_metrics=state.metrics,
            run_started=run_started,
            http_budget=http_budget,
        )
