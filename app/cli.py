import argparse
import copy
import json
import os
import sys
from pathlib import Path

from sage.core.orchestrator import SAGECoreOrchestrator
from sage.core.mcp_audit import MCPAuditRunner
from sage.core.verifier import VerificationJudge
from sage.core.program_policy import ProgramPolicy, ProgramPolicyInterpreter
from sage.app.installer import install_all, check_all
from sage.app.tui import run_tui
from sage.llm.client import LLMClient, LLMClientError
from sage.registry.loader import load_tools_manifest
from sage.handoff.store import HandoffStore
from sage.http_input import load_imported_request
from sage.execution.interactive_login import capture_interactive_login, validate_identity_name
from sage.targets import detect_target_spec
from sage.utils.logger import get_logger


BARON_OLLAMA_MODEL = "huggingface.co/AlicanKiraz0/Cybersecurity-BaronLLM_Offensive_Security_LLM_Q6_K_GGUF:Q6_K"
OFFLINE_ENV_TRUE_VALUES = {"1", "true", "yes", "on"}
OFFLINE_LLM_PREFIXES = (
    "SAGE_PLANNER_LLM",
    "SAGE_PLANNER_SECONDARY_LLM",
    "SAGE_LLM",
    "SAGE_CHAT_LLM",
)
OFFLINE_LOCAL_REVIEW_PREFIXES = (
    "SAGE_VERIFY_LLM",
    "SAGE_REVIEW_PRIMARY_LLM",
    "SAGE_POC_LLM",
)
LLM_ENV_SUFFIXES = ("PROVIDER", "BASE_URL", "MODEL", "API_KEY", "TIMEOUT_SEC", "START_CMD")


def _load_local_env() -> None:
    candidate_paths = [
        Path(".env"),
        Path(__file__).resolve().parents[1] / ".env",
    ]
    seen: set[Path] = set()
    for env_path in candidate_paths:
        env_path = env_path.resolve()
        if env_path in seen or not env_path.exists():
            continue
        seen.add(env_path)
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if not key or key in os.environ:
                continue
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
                value = value[1:-1]
            os.environ[key] = value


def _load_identities(path: str | None) -> list[dict]:
    """Load access-control identities from a JSON file: ``[{name, cookies, headers}, ...]``.

    Session tokens live only in this operator-provided file; SAGE holds them on the runner and
    never writes them to artifacts. Returns an empty list when no file is given.
    """
    if not path:
        return []
    import json

    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(f"could not read --identities-file {path}: {exc}")
    if isinstance(data, dict) and isinstance(data.get("identities"), list):
        data = data["identities"]
    if not isinstance(data, list):
        raise SystemExit("--identities-file must be a JSON list of {name, cookies, headers} objects")
    return data


def _add_interactive_login_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--interactive-login",
        action="store_true",
        help="open a visible Chromium window and use the completed login for this run only",
    )
    parser.add_argument("--login-url", default="", help="login page URL; defaults to the target")
    parser.add_argument("--login-identity", default="primary", help="safe label for the captured identity")
    parser.add_argument(
        "--interactive-identity",
        action="append",
        default=[],
        metavar="NAME[=LOGIN_URL]",
        help=(
            "capture a separate visible-browser identity; repeat for attacker/victim "
            "(maximum 2, implies --interactive-login)"
        ),
    )
    parser.add_argument(
        "--login-browser",
        choices=["chromium", "chrome", "msedge"],
        default="chromium",
        help="visible browser channel",
    )
    parser.add_argument(
        "--login-complete-url",
        default="",
        help="optional Playwright URL glob that marks login complete; otherwise press Enter",
    )
    parser.add_argument("--login-timeout", type=int, default=300, help="interactive login timeout in seconds")
    parser.add_argument(
        "--auth-scope",
        action="append",
        default=[],
        help="additional hostname/wildcard required by login or SSO; target host is always included",
    )
    parser.add_argument(
        "--login-token-key",
        default="",
        help="optional local/sessionStorage key to map to an in-memory Authorization header",
    )
    parser.add_argument("--login-token-prefix", default="Bearer", help="Authorization prefix for --login-token-key")
    parser.add_argument(
        "--allow-dangerous-browser-actions",
        action="store_true",
        help=(
            "click bounded destructive/state-changing UI controls; requires --profile exploit "
            "and explicit --scope"
        ),
    )
    parser.add_argument(
        "--max-dangerous-browser-clicks",
        type=int,
        default=3,
        help="maximum destructive UI clicks when --allow-dangerous-browser-actions is enabled",
    )


def _interactive_login_specs(args: argparse.Namespace) -> list[tuple[str, str]]:
    raw_specs = list(getattr(args, "interactive_identity", []) or [])
    if not raw_specs:
        if not bool(getattr(args, "interactive_login", False)):
            return []
        return [
            (
                validate_identity_name(
                    str(getattr(args, "login_identity", "primary") or "primary").strip()
                ),
                str(getattr(args, "login_url", "") or "").strip(),
            )
        ]
    if len(raw_specs) > 2:
        raise ValueError("at most 2 --interactive-identity values are supported for AuthZ comparison")
    default_login_url = str(getattr(args, "login_url", "") or "").strip()
    specs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in raw_specs:
        value = str(raw or "").strip()
        name, separator, login_url = value.partition("=")
        name = name.strip()
        login_url = login_url.strip() if separator else default_login_url
        if not name:
            raise ValueError("--interactive-identity requires NAME or NAME=LOGIN_URL")
        name = validate_identity_name(name)
        if name in seen:
            raise ValueError(f"duplicate interactive identity: {name}")
        seen.add(name)
        specs.append((name, login_url))
    return specs


def _install_operator_auth(orchestrator: SAGECoreOrchestrator, args: argparse.Namespace, target: str) -> None:
    """Install operator-pasted session cookies/headers as the default authenticated session for
    the whole scan (headless authenticated scanning without a browser). Held in memory only."""
    cookie_specs = list(getattr(args, "auth_cookie", []) or [])
    header_specs = list(getattr(args, "auth_header", []) or [])
    if not cookie_specs and not header_specs:
        return
    cookies = []
    for raw in cookie_specs:
        name, sep, value = str(raw).partition("=")
        if sep and name.strip():
            cookies.append({"name": name.strip(), "value": value.strip(), "path": "/"})
    headers = {}
    for raw in header_specs:
        name, sep, value = str(raw).partition(":")
        if sep and name.strip():
            headers[name.strip()] = value.strip()
    runtime = getattr(orchestrator, "runtime", None)
    if runtime is None or not hasattr(runtime, "configure_browser_session"):
        raise SystemExit("runtime does not support authenticated sessions")
    runtime.configure_browser_session(
        target=target,
        storage_state={},
        session_storage={},
        cookies=cookies,
        headers=headers,
        identity_name="operator",
        make_default=True,
    )
    print(
        f"Authenticated session installed: {len(cookies)} cookie(s), {len(headers)} header(s) "
        "(memory-only)",
        file=sys.stderr,
    )


def _capture_login_for_run(
    *,
    orchestrator: SAGECoreOrchestrator,
    args: argparse.Namespace,
    target: str,
    identities: list[dict],
    imported_request: dict | None = None,
) -> tuple[list[dict], dict | None]:
    try:
        specs = _interactive_login_specs(args)
    except ValueError as exc:
        raise SystemExit(f"interactive login failed: {exc}") from exc
    if not specs:
        return identities, imported_request
    captured_sessions = []
    try:
        runtime = getattr(orchestrator, "runtime", None)
        if runtime is None or not hasattr(runtime, "configure_browser_session"):
            raise RuntimeError("runtime does not support interactive browser sessions")
        for index, (identity_name, login_url) in enumerate(specs):
            print(
                f"Opening interactive login {index + 1}/{len(specs)} for identity {identity_name!r}...",
                file=sys.stderr,
            )
            captured = capture_interactive_login(
                target=target,
                login_url=login_url,
                identity_name=identity_name,
                auth_scope=list(getattr(args, "auth_scope", []) or []),
                browser_channel=str(getattr(args, "login_browser", "chromium") or "chromium"),
                complete_url=str(getattr(args, "login_complete_url", "") or ""),
                timeout_sec=int(getattr(args, "login_timeout", 300) or 300),
                ignore_https_errors=bool(getattr(args, "insecure_tls", False)),
                token_key=str(getattr(args, "login_token_key", "") or ""),
                token_prefix=str(getattr(args, "login_token_prefix", "Bearer") or "Bearer"),
            )
            runtime.configure_browser_session(
                target=target,
                storage_state=captured.storage_state,
                session_storage=captured.session_storage,
                cookies=captured.http_cookies,
                headers=captured.http_headers,
                authenticated_origin=captured.target_origin,
                identity_name=captured.identity_name,
                make_default=index == 0,
                browser_channel=captured.browser_channel,
            )
            for request_template in captured.request_templates:
                runtime.configure_request_template(request_template)
            captured_sessions.append(captured)
            print(
                "Interactive login captured: "
                + json.dumps(captured.safe_metadata(), ensure_ascii=True),
                file=sys.stderr,
            )
    except KeyboardInterrupt:
        runtime = getattr(orchestrator, "runtime", None)
        if runtime is not None and hasattr(runtime, "clear_sensitive_state"):
            runtime.clear_sensitive_state()
        os.environ.pop("SAGE_AUTHZ_ENABLED", None)
        raise
    except Exception as exc:  # noqa: BLE001 - credential cleanup is required for every browser failure
        runtime = getattr(orchestrator, "runtime", None)
        if runtime is not None and hasattr(runtime, "clear_sensitive_state"):
            runtime.clear_sensitive_state()
        os.environ.pop("SAGE_AUTHZ_ENABLED", None)
        raise SystemExit(f"interactive login failed: {exc}") from exc

    captured_names = {captured.identity_name for captured in captured_sessions}
    captured_identities = [
        captured.identity_config()
        for captured in captured_sessions
        if captured.http_cookies or captured.http_headers
    ]
    merged = captured_identities + [
        item
        for item in identities
        if str(item.get("name", "")) not in captured_names
    ]
    template = copy.deepcopy(imported_request) if imported_request is not None else None
    if template is not None:
        headers = {
            str(key): str(value)
            for key, value in (template.get("headers", {}) or {}).items()
        }
        headers = {
            key: value
            for key, value in headers.items()
            if key.lower() not in {"authorization", "proxy-authorization", "cookie"}
        }
        template["headers"] = headers
    return merged, template


def _clear_sensitive_runtime(orchestrator: object) -> None:
    runtime = getattr(orchestrator, "runtime", None)
    if runtime is not None and hasattr(runtime, "clear_sensitive_state"):
        runtime.clear_sensitive_state()
    os.environ.pop("SAGE_AUTHZ_ENABLED", None)


def _offline_mode_enabled(args: argparse.Namespace | None = None) -> bool:
    if args is not None and bool(getattr(args, "offline", False)):
        return True
    return os.environ.get("SAGE_OFFLINE_MODE", "").strip().lower() in OFFLINE_ENV_TRUE_VALUES


def _clear_llm_role(prefix: str) -> None:
    for suffix in LLM_ENV_SUFFIXES:
        os.environ.pop(f"{prefix}_{suffix}", None)


def _apply_offline_mode_defaults() -> None:
    os.environ["SAGE_OFFLINE_MODE"] = "1"
    os.environ["SAGE_MAX_LLM_CALLS"] = "0"
    os.environ["SAGE_ENABLE_SECONDARY_PLANNER"] = "0"
    os.environ["SAGE_ENABLE_EVIDENCE_SUMMARY"] = "0"
    for prefix in OFFLINE_LLM_PREFIXES:
        _clear_llm_role(prefix)
    for prefix in OFFLINE_LOCAL_REVIEW_PREFIXES:
        os.environ[f"{prefix}_PROVIDER"] = "ollama"
        os.environ[f"{prefix}_BASE_URL"] = "http://127.0.0.1:11434"
        os.environ[f"{prefix}_MODEL"] = BARON_OLLAMA_MODEL
        os.environ[f"{prefix}_API_KEY"] = ""
        os.environ[f"{prefix}_TIMEOUT_SEC"] = "120"


def _offline_mode_env_keys() -> set[str]:
    keys = {
        "SAGE_OFFLINE_MODE",
        "SAGE_MAX_LLM_CALLS",
        "SAGE_ENABLE_SECONDARY_PLANNER",
        "SAGE_ENABLE_EVIDENCE_SUMMARY",
    }
    prefixes = (*OFFLINE_LLM_PREFIXES, *OFFLINE_LOCAL_REVIEW_PREFIXES)
    for prefix in prefixes:
        for suffix in LLM_ENV_SUFFIXES:
            keys.add(f"{prefix}_{suffix}")
    return keys


def _snapshot_env(keys: set[str]) -> dict[str, str | None]:
    return {key: os.environ.get(key) for key in keys}


def _restore_env(snapshot: dict[str, str | None]) -> None:
    for key, value in snapshot.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value


def _warmup_local_llms() -> None:
    roles = [
        ("SAGE_PLANNER_LLM", "SAGE_LLM"),
        ("SAGE_CHAT_LLM", "SAGE_LLM"),
        ("SAGE_VERIFY_LLM", "SAGE_LLM"),
        ("SAGE_REVIEW_PRIMARY_LLM", "SAGE_VERIFY_LLM"),
        ("SAGE_POC_LLM", "SAGE_VERIFY_LLM"),
    ]
    if os.environ.get("SAGE_ENABLE_SECONDARY_PLANNER", "").strip().lower() in {"1", "true", "yes", "on"}:
        roles.append(("SAGE_PLANNER_SECONDARY_LLM", "SAGE_LLM"))
    if os.environ.get("SAGE_ENABLE_SECONDARY_REVIEW", "").strip().lower() in {"1", "true", "yes", "on"}:
        roles.append(("SAGE_REVIEW_SECONDARY_LLM", "SAGE_VERIFY_LLM"))
    for prefix, fallback in roles:
        try:
            LLMClient.warmup_from_env(prefix=prefix, fallback_prefix=fallback)
        except Exception:
            continue


def _compose_cli_instruction(
    instruction: str = "",
    description: str = "",
    context: str = "",
    wargame: bool = False,
    offline: bool = False,
    poc: bool = False,
) -> str:
    parts: list[str] = []
    if instruction.strip():
        parts.append(f"Primary objective: {instruction.strip()}")
    if description.strip():
        parts.append(f"Problem description: {description.strip()}")
    if context.strip():
        parts.append(
            "Local context priority: inspect the provided file/repository first, derive concrete hypotheses from code, "
            "then validate against the web target with executable evidence."
        )
    if wargame:
        parts.append(
            "Wargame mode: prioritize the shortest valid exploit chain, flag, flag.txt, credentials, secrets, and proof-bearing output."
        )
    if offline:
        if poc:
            parts.append(
                "Offline PoC mode: do not use remote LLMs. Use deterministic scoped execution for explicitly allowed candidate PoC evidence, "
                "record baseline/test/diff artifacts, and keep all data local."
            )
        else:
            parts.append(
                "Offline safe mode: do not use remote LLMs and do not auto-execute exploit PoCs. "
                "Prefer passive discovery, safe validation, candidate ranking, and local verifier review."
            )
    return "\n".join(parts)


def _add_program_policy_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--program-rules",
        default="",
        help="natural-language bug-bounty/red-team rules to interpret and enforce",
    )
    parser.add_argument(
        "--program-rules-file",
        default="",
        help="UTF-8 file containing natural-language program rules",
    )
    parser.add_argument(
        "--program-policy",
        default="",
        help="reviewed program_policy.json; skips LLM interpretation",
    )
    parser.add_argument(
        "--accept-policy-ambiguities",
        action="store_true",
        help="run despite ambiguity warnings; interpreted hard restrictions still apply",
    )


def _load_program_policy(args: argparse.Namespace) -> ProgramPolicy | None:
    structured_path = str(getattr(args, "program_policy", "") or "").strip()
    inline = str(getattr(args, "program_rules", "") or "").strip()
    rules_path = str(getattr(args, "program_rules_file", "") or "").strip()
    if structured_path and (inline or rules_path):
        raise SystemExit("use --program-policy or natural-language rules, not both")
    try:
        if structured_path:
            payload = json.loads(Path(structured_path).read_text(encoding="utf-8"))
            policy = ProgramPolicy.from_dict(payload)
        else:
            parts = [inline] if inline else []
            if rules_path:
                parts.append(Path(rules_path).read_text(encoding="utf-8"))
            if not parts:
                return None
            policy = ProgramPolicyInterpreter().interpret("\n\n".join(parts))
    except (OSError, ValueError, json.JSONDecodeError, LLMClientError) as exc:
        raise SystemExit(f"could not interpret program policy: {exc}") from exc
    if policy.ambiguities and not bool(getattr(args, "accept_policy_ambiguities", False)):
        detail = "\n  - ".join(policy.ambiguities)
        raise SystemExit(
            "program policy contains ambiguities and was not activated:\n  - "
            + detail
            + "\nReview the rules or pass --accept-policy-ambiguities explicitly."
        )
    print(
        "Program policy activated:\n"
        + json.dumps(policy.to_dict(include_source=False), indent=2, ensure_ascii=False),
        file=sys.stderr,
    )
    return policy


def _run_context_first(
    orchestrator: SAGECoreOrchestrator,
    context: str,
    web_target: str,
    instruction: str,
) -> dict:
    context_spec = detect_target_spec(context)
    if context_spec.kind not in {"file", "repo"}:
        raise RuntimeError(f"context must be a local file or repository path: {context}")
    context_instruction = (
        f"Use this local context before web reconnaissance for target {web_target}. "
        "If this is a file, treat it as the priority source of truth. "
        f"{instruction}".strip()
    )
    return orchestrator.run(
        target=context_spec.normalized,
        force=False,
        resume=False,
        scenario="repo_audit",
        scope_allowlist=[],
        scan_mode="balanced",
        instruction=context_instruction,
        max_candidates=None,
        llm_budget_usd=None,
        verification_enabled=False,
    )


def _context_hypothesis_instruction(orchestrator: SAGECoreOrchestrator) -> str:
    try:
        findings = list((orchestrator.kg.summary() or {}).get("top_findings", []) or [])
    except Exception:
        findings = []
    if not findings:
        return ""
    selected: list[str] = []
    for item in findings:
        item_type = str(item.get("type", "") or "")
        item_value = str(item.get("value", "") or "")
        if item_type not in {"source_hint", "credential", "endpoint", "parameter", "form", "vuln", "capability"}:
            continue
        if not item_value:
            continue
        selected.append(f"{item_type}={item_value}")
        if len(selected) >= 12:
            break
    if not selected:
        return ""
    return (
        "Context-derived hypotheses from local source: "
        + "; ".join(selected)
        + ". Prefer validating these concrete source-derived leads before generic crawling."
    )


def _add_burp_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--burp",
        action="store_true",
        help="allow SAGE to use Burp MCP for bounded replays of interesting HTTP candidates",
    )
    parser.add_argument(
        "--burp-mcp-url",
        default=os.environ.get("SAGE_BURP_MCP_URL", "http://127.0.0.1:9876"),
        help="Burp MCP server URL",
    )
    parser.add_argument(
        "--approve-burp",
        action="store_true",
        help="non-interactively approve the run-scoped Burp MCP permission",
    )


def _approve_burp_for_run(args: argparse.Namespace, target: str) -> bool:
    if not bool(getattr(args, "burp", False)):
        return False
    if bool(getattr(args, "approve_burp", False)):
        return True
    if not sys.stdin.isatty():
        raise SystemExit("Burp MCP requires one run-scoped approval; rerun with --approve-burp")
    max_requests = getattr(args, "max_requests", None)
    request_limit = str(max_requests) if max_requests is not None else "the active SAGE request budget"
    prompt = (
        "\nAllow SAGE to replay selected, non-destructive HTTP candidates through Burp MCP?\n"
        f"  Target: {target}\n"
        f"  Burp MCP: {getattr(args, 'burp_mcp_url', 'http://127.0.0.1:9876')}\n"
        f"  Limit: {request_limit}; target scope and SAGE safety policy remain enforced\n"
        "Type 'yes' to approve this run: "
    )
    return input(prompt).strip().lower() == "yes"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sage", description="SAGE security orchestrator (scaffold)")
    sub = parser.add_subparsers(dest="command", required=False)

    run_p = sub.add_parser("run", help="run a target workflow")
    run_p.add_argument("target", help="target hostname, URL, or local repository path")
    run_p.add_argument("--profile", default="safe", choices=["safe", "normal", "exploit"], help="policy profile")
    run_p.add_argument("--scan-mode", default="balanced", choices=["quick", "balanced", "deep"], help="scan depth mode")
    run_p.add_argument("--instruction", default="", help="operator instruction to steer adaptive planning")
    run_p.add_argument("--description", default="", help="problem or website description to include in planning context")
    run_p.add_argument("--context", default="", help="local file or repository to inspect before the web target")
    run_p.add_argument("--force", action="store_true", help="allow destructive/high-risk steps")
    run_p.add_argument("--resume", action="store_true", help="resume from snapshot if present")
    run_p.add_argument("--scenario", default="default", help="scenario key from registry/scenarios.yaml")
    run_p.add_argument("--scope", action="append", default=[], help="additional allowlist scope rule (supports wildcard/CIDR)")
    run_p.add_argument("--offline", action="store_true", help="disable remote LLMs and use deterministic planning with local verification defaults")
    run_p.add_argument("--insecure-tls", action="store_true", help="allow invalid target TLS certificates (authorized labs only)")
    run_p.add_argument("--handoff", action="store_true", help="write structured model-to-model handoff packets")
    run_p.add_argument("--poc", action="store_true", help="write handoff packets and execute gated PoC steps")
    run_p.add_argument("--handoff-dir", default="artifacts/handoff", help="handoff artifact directory")
    run_p.add_argument("--no-auto-poc", action="store_true", help="write PoC plan only; do not write automatic PoC result")
    run_p.add_argument("--wargame", action="store_true", help="allow scoped wargame PoC and flag capture behavior")
    run_p.add_argument("--max-candidates", type=int, default=None, help="maximum candidates to keep for CRS triage")
    run_p.add_argument("--llm-budget-usd", type=float, default=None, help="soft LLM budget annotation for this run")
    run_p.add_argument("--max-requests", type=int, default=None, help="hard HTTP request limit for this run")
    run_p.add_argument("--max-rps", type=float, default=None, help="maximum shared HTTP requests per second")
    run_p.add_argument("--max-wall-time", type=float, default=None, help="HTTP request wall-clock budget in seconds")
    run_p.add_argument("--max-network-concurrency", type=int, default=None, help="maximum shared in-flight network requests")
    run_p.add_argument("--max-retries", type=int, default=None, help="maximum idempotent transport retries")
    run_p.add_argument("--retry-backoff", type=float, default=None, help="base exponential retry backoff in seconds")
    run_p.add_argument(
        "--stop-on-confirmed",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="stop redundant targeted probes after confirmation (enabled by default for quick scans)",
    )
    run_p.add_argument("--identities-file", default=None, help="JSON file of access-control identities [{name, cookies, headers}] for IDOR/authz probing")
    run_p.add_argument("--auth-cookie", action="append", default=[], metavar="NAME=VALUE", help="session cookie applied to every request, e.g. 'JSESSIONID=...' (repeatable; headless authenticated scan)")
    run_p.add_argument("--auth-header", action="append", default=[], metavar="'Name: Value'", help="auth header applied to every request, e.g. 'Authorization: Bearer ...' (repeatable)")
    run_p.add_argument("--auto-auth", action="store_true", help="autonomously self-register a throwaway account, log in, and scan authenticated (authorized targets only)")
    run_p.add_argument("--auto-idor", action="store_true", help="autonomously provision two accounts and test broken object-level authorization / IDOR (authorized targets only)")
    _add_burp_args(run_p)
    _add_interactive_login_args(run_p)
    _add_program_policy_args(run_p)

    request_p = sub.add_parser("run-request", help="replay and test an operator-captured raw HTTP, curl, or HAR request")
    request_p.add_argument("request_file", help="raw HTTP request, curl command, or HAR file")
    request_p.add_argument("--format", choices=["auto", "raw", "curl", "har"], default="auto")
    request_p.add_argument("--har-entry", type=int, default=0, help="zero-based HAR request entry index")
    request_p.add_argument("--base-url", default="", help="origin for a relative raw request without Host")
    request_p.add_argument("--csrf-url", default="", help="page used to refresh an HTML CSRF token")
    request_p.add_argument("--csrf-field", default="", help="form/JSON field to replace with the refreshed CSRF token")
    request_p.add_argument("--csrf-header", default="", help="header to replace with the refreshed CSRF token")
    request_p.add_argument("--profile", default="exploit", choices=["safe", "normal", "exploit"])
    request_p.add_argument("--scan-mode", default="balanced", choices=["quick", "balanced", "deep"])
    request_p.add_argument("--instruction", default="", help="operator instruction for the captured request")
    request_p.add_argument("--scope", action="append", default=[], help="explicit allowlist rule; required by risky profiles")
    request_p.add_argument("--offline", action="store_true", help="disable remote LLM use")
    request_p.add_argument("--insecure-tls", action="store_true", help="allow invalid target TLS certificates")
    request_p.add_argument("--poc", action="store_true", help="execute gated class-specific PoC replay")
    request_p.add_argument("--handoff", action="store_true", help="write structured handoff packets")
    request_p.add_argument("--handoff-dir", default="artifacts/handoff")
    request_p.add_argument("--no-auto-poc", action="store_true")
    request_p.add_argument("--identities-file", default=None)
    request_p.add_argument("--max-candidates", type=int, default=None)
    request_p.add_argument("--max-requests", type=int, default=None)
    request_p.add_argument("--max-rps", type=float, default=None)
    request_p.add_argument("--max-wall-time", type=float, default=None)
    request_p.add_argument("--max-network-concurrency", type=int, default=None)
    request_p.add_argument("--max-retries", type=int, default=None)
    request_p.add_argument("--retry-backoff", type=float, default=None)
    _add_burp_args(request_p)
    _add_interactive_login_args(request_p)
    _add_program_policy_args(request_p)

    verify_p = sub.add_parser("verify", help="run workflow and perform AI verification")
    verify_p.add_argument("target", help="target hostname, URL, or local repository path")
    verify_p.add_argument("--profile", default="safe", choices=["safe", "normal", "exploit"], help="policy profile")
    verify_p.add_argument("--min-score", type=int, default=70, help="minimum score threshold")
    verify_p.add_argument("--scan-mode", default="balanced", choices=["quick", "balanced", "deep"], help="scan depth mode")
    verify_p.add_argument("--instruction", default="", help="operator instruction to steer adaptive planning")
    verify_p.add_argument("--description", default="", help="problem or website description to include in planning context")
    verify_p.add_argument("--context", default="", help="local file or repository to inspect before the web target")
    verify_p.add_argument("--force", action="store_true", help="allow destructive/high-risk steps")
    verify_p.add_argument("--resume", action="store_true", help="resume from snapshot if present")
    verify_p.add_argument("--scenario", default="default", help="scenario key from registry/scenarios.yaml")
    verify_p.add_argument("--scope", action="append", default=[], help="additional allowlist scope rule (supports wildcard/CIDR)")
    verify_p.add_argument("--offline", action="store_true", help="disable remote LLMs and use deterministic planning with local verification defaults")
    verify_p.add_argument("--insecure-tls", action="store_true", help="allow invalid target TLS certificates (authorized labs only)")
    verify_p.add_argument("--handoff", action="store_true", help="write structured model-to-model handoff packets")
    verify_p.add_argument("--poc", action="store_true", help="write handoff packets and execute gated PoC steps")
    verify_p.add_argument("--handoff-dir", default="artifacts/handoff", help="handoff artifact directory")
    verify_p.add_argument("--no-auto-poc", action="store_true", help="write PoC plan only; do not write automatic PoC result")
    verify_p.add_argument("--wargame", action="store_true", help="allow scoped wargame PoC and flag capture behavior")
    verify_p.add_argument("--max-candidates", type=int, default=None, help="maximum candidates to keep for CRS triage")
    verify_p.add_argument("--llm-budget-usd", type=float, default=None, help="soft LLM budget annotation for this run")
    verify_p.add_argument("--max-requests", type=int, default=None, help="hard HTTP request limit for this run")
    verify_p.add_argument("--max-rps", type=float, default=None, help="maximum shared HTTP requests per second")
    verify_p.add_argument("--max-wall-time", type=float, default=None, help="HTTP request wall-clock budget in seconds")
    verify_p.add_argument("--max-network-concurrency", type=int, default=None, help="maximum shared in-flight network requests")
    verify_p.add_argument("--max-retries", type=int, default=None, help="maximum idempotent transport retries")
    verify_p.add_argument("--retry-backoff", type=float, default=None, help="base exponential retry backoff in seconds")
    verify_p.add_argument(
        "--stop-on-confirmed",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="stop redundant targeted probes after confirmation (enabled by default for quick scans)",
    )
    verify_p.add_argument("--identities-file", default=None, help="JSON file of access-control identities [{name, cookies, headers}] for IDOR/authz probing")
    verify_p.add_argument("--auth-cookie", action="append", default=[], metavar="NAME=VALUE", help="session cookie applied to every request (repeatable; headless authenticated scan)")
    verify_p.add_argument("--auth-header", action="append", default=[], metavar="'Name: Value'", help="auth header applied to every request (repeatable)")
    verify_p.add_argument("--auto-auth", action="store_true", help="autonomously self-register a throwaway account, log in, and scan authenticated (authorized targets only)")
    verify_p.add_argument("--auto-idor", action="store_true", help="autonomously provision two accounts and test broken object-level authorization / IDOR (authorized targets only)")
    _add_burp_args(verify_p)
    _add_interactive_login_args(verify_p)
    _add_program_policy_args(verify_p)

    mcp_p = sub.add_parser("mcp-audit", help="run dedicated MCP audit workflow")
    mcp_p.add_argument("target", help="HTTP MCP endpoint target")
    mcp_p.add_argument("--profile", default="safe", choices=["safe", "normal", "exploit"], help="policy profile")
    mcp_p.add_argument("--instruction", default="mcp audit", help="operator instruction to steer MCP audit")
    mcp_p.add_argument("--max-steps", type=int, default=8, help="maximum MCP audit steps")
    mcp_p.add_argument("--min-score", type=int, default=70, help="minimum score threshold")

    sub.add_parser("tools", help="list registered tools")

    install_p = sub.add_parser("install", help="install tools defined in tools.yaml")
    install_p.add_argument("tool", nargs="*", help="specific tool names to install (default: all)")

    sub.add_parser("check", help="check which tools are installed")
    llm_check_p = sub.add_parser("llm-check", help="check LLM connectivity and JSON output")
    llm_check_p.add_argument(
        "--role",
        default="verify",
        choices=["shared", "planner", "verify", "review", "poc", "chat"],
        help="which configured LLM role to check",
    )

    tui_p = sub.add_parser("tui", help="open local terminal dashboard")
    tui_p.add_argument("target", nargs="?", default="localhost", help="target to inspect artifacts")

    handoff_p = sub.add_parser("handoff", help="inspect handoff artifacts")
    handoff_sub = handoff_p.add_subparsers(dest="handoff_command", required=True)
    handoff_list = handoff_sub.add_parser("list", help="list handoff finding ids")
    handoff_list.add_argument("--handoff-dir", default="artifacts/handoff", help="handoff artifact directory")
    handoff_show = handoff_sub.add_parser("show", help="show handoff markdown files for a finding")
    handoff_show.add_argument("finding_id", help="finding id, e.g. SAGE-FINDING-0001")
    handoff_show.add_argument("--handoff-dir", default="artifacts/handoff", help="handoff artifact directory")
    return parser


def main(argv: list[str] | None = None) -> int:
    _load_local_env()
    args = _build_parser().parse_args(argv)
    offline_snapshot = _snapshot_env(_offline_mode_env_keys()) if bool(getattr(args, "offline", False)) else None
    if _offline_mode_enabled(args):
        _apply_offline_mode_defaults()
    try:
        return _main_impl(args)
    finally:
        if offline_snapshot is not None:
            _restore_env(offline_snapshot)


def _main_impl(args: argparse.Namespace) -> int:
    log = get_logger(__name__)

    if bool(getattr(args, "allow_dangerous_browser_actions", False)):
        if str(getattr(args, "profile", "")) != "exploit":
            raise SystemExit("--allow-dangerous-browser-actions requires --profile exploit")
        if not list(getattr(args, "scope", []) or []):
            raise SystemExit("--allow-dangerous-browser-actions requires at least one explicit --scope")
        max_dangerous = int(getattr(args, "max_dangerous_browser_clicks", 3) or 0)
        if not 1 <= max_dangerous <= 20:
            raise SystemExit("--max-dangerous-browser-clicks must be between 1 and 20")

    if args.command is None:
        _warmup_local_llms()
        run_tui()
        return 0

    if args.command == "tools":
        manifest = load_tools_manifest()
        for name, meta in manifest.get("tools", {}).items():
            summary = meta.get("summary", "")
            print(f"{name}\t{summary}")
        return 0

    if args.command == "run":
        program_policy = _load_program_policy(args)
        orch = SAGECoreOrchestrator(profile=args.profile)
        burp_approved = _approve_burp_for_run(args, args.target)
        log.info("starting session", extra={"target": args.target, "profile": args.profile})
        composed_instruction = _compose_cli_instruction(
            instruction=args.instruction,
            description=args.description,
            context=args.context,
            wargame=args.wargame,
            offline=args.offline,
            poc=args.poc,
        )
        if args.context:
            _run_context_first(orch, context=args.context, web_target=args.target, instruction=composed_instruction)
            context_hypothesis = _context_hypothesis_instruction(orch)
            if context_hypothesis:
                composed_instruction = f"{composed_instruction}\n{context_hypothesis}".strip()
        identities, _ = _capture_login_for_run(
            orchestrator=orch,
            args=args,
            target=args.target,
            identities=_load_identities(getattr(args, "identities_file", None)),
        )
        _install_operator_auth(orch, args, args.target)
        try:
            orch.run(
                target=args.target,
                force=args.force,
                resume=args.resume,
                scenario=args.scenario,
                scope_allowlist=args.scope,
                auto_auth=args.auto_auth,
                auto_idor=args.auto_idor,
                scan_mode=args.scan_mode,
                instruction=composed_instruction,
                handoff_enabled=args.handoff or args.poc or args.wargame,
                handoff_dir=args.handoff_dir,
                no_auto_poc=args.no_auto_poc,
                wargame_mode=args.wargame,
                max_candidates=args.max_candidates,
                llm_budget_usd=args.llm_budget_usd,
                max_requests=args.max_requests,
                max_rps=args.max_rps,
                max_wall_time_sec=args.max_wall_time,
                max_network_concurrency=args.max_network_concurrency,
                max_retries=args.max_retries,
                retry_backoff_sec=args.retry_backoff,
                stop_on_confirmed=args.stop_on_confirmed,
                identities=identities,
                tls_verify=not args.insecure_tls,
                allow_dangerous_browser_actions=args.allow_dangerous_browser_actions,
                max_dangerous_browser_clicks=args.max_dangerous_browser_clicks,
                burp_enabled=args.burp,
                burp_approved=burp_approved,
                burp_mcp_url=args.burp_mcp_url,
                program_policy=program_policy,
            )
        finally:
            _clear_sensitive_runtime(orch)
        return 0

    if args.command == "run-request":
        program_policy = _load_program_policy(args)
        try:
            imported = load_imported_request(
                args.request_file,
                input_format=args.format,
                base_url=args.base_url,
                har_entry=args.har_entry,
                csrf_url=args.csrf_url,
                csrf_field=args.csrf_field,
                csrf_header=args.csrf_header,
            )
        except (OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise SystemExit(f"could not import request: {exc}") from exc
        orch = SAGECoreOrchestrator(profile=args.profile)
        burp_approved = _approve_burp_for_run(args, imported.url)
        instruction = _compose_cli_instruction(
            instruction=args.instruction or "analyze the operator-captured request and produce bounded deterministic proof",
            offline=args.offline,
            poc=args.poc,
        )
        identities, imported_template = _capture_login_for_run(
            orchestrator=orch,
            args=args,
            target=imported.url,
            identities=_load_identities(args.identities_file),
            imported_request=imported.runtime_template(),
        )
        try:
            result = orch.run(
                target=imported.url,
                scenario="default",
                scope_allowlist=args.scope,
                scan_mode=args.scan_mode,
                instruction=instruction,
                handoff_enabled=args.handoff or args.poc,
                handoff_dir=args.handoff_dir,
                no_auto_poc=args.no_auto_poc,
                max_candidates=args.max_candidates,
                max_requests=args.max_requests,
                max_rps=args.max_rps,
                max_wall_time_sec=args.max_wall_time,
                max_network_concurrency=args.max_network_concurrency,
                max_retries=args.max_retries,
                retry_backoff_sec=args.retry_backoff,
                identities=identities,
                tls_verify=not args.insecure_tls,
                imported_request=imported_template,
                allow_dangerous_browser_actions=args.allow_dangerous_browser_actions,
                max_dangerous_browser_clicks=args.max_dangerous_browser_clicks,
                burp_enabled=args.burp,
                burp_approved=burp_approved,
                burp_mcp_url=args.burp_mcp_url,
                program_policy=program_policy,
            )
        finally:
            _clear_sensitive_runtime(orch)
        print(
            json.dumps(
                {
                    "imported_request": imported.safe_metadata(),
                    "output_dir": result.get("output_dir"),
                    "handoff_artifacts": result.get("handoff_artifacts", []),
                },
                indent=2,
                ensure_ascii=True,
            )
        )
        return 0

    if args.command == "verify":
        program_policy = _load_program_policy(args)
        orch = SAGECoreOrchestrator(profile=args.profile)
        burp_approved = _approve_burp_for_run(args, args.target)
        log.info("starting verification session", extra={"target": args.target, "profile": args.profile})
        composed_instruction = _compose_cli_instruction(
            instruction=args.instruction,
            description=args.description,
            context=args.context,
            wargame=args.wargame,
            offline=args.offline,
            poc=args.poc,
        )
        if args.context:
            _run_context_first(orch, context=args.context, web_target=args.target, instruction=composed_instruction)
            context_hypothesis = _context_hypothesis_instruction(orch)
            if context_hypothesis:
                composed_instruction = f"{composed_instruction}\n{context_hypothesis}".strip()
        identities, _ = _capture_login_for_run(
            orchestrator=orch,
            args=args,
            target=args.target,
            identities=_load_identities(getattr(args, "identities_file", None)),
        )
        _install_operator_auth(orch, args, args.target)
        try:
            run_result = orch.run(
                target=args.target,
                force=args.force,
                resume=args.resume,
                scenario=args.scenario,
                scope_allowlist=args.scope,
                auto_auth=args.auto_auth,
                auto_idor=args.auto_idor,
                scan_mode=args.scan_mode,
                instruction=composed_instruction,
                handoff_enabled=args.handoff or args.poc or args.wargame,
                handoff_dir=args.handoff_dir,
                no_auto_poc=args.no_auto_poc,
                wargame_mode=args.wargame,
                max_candidates=args.max_candidates,
                llm_budget_usd=args.llm_budget_usd,
                max_requests=args.max_requests,
                max_rps=args.max_rps,
                max_wall_time_sec=args.max_wall_time,
                max_network_concurrency=args.max_network_concurrency,
                max_retries=args.max_retries,
                retry_backoff_sec=args.retry_backoff,
                stop_on_confirmed=args.stop_on_confirmed,
                identities=identities,
                tls_verify=not args.insecure_tls,
                allow_dangerous_browser_actions=args.allow_dangerous_browser_actions,
                max_dangerous_browser_clicks=args.max_dangerous_browser_clicks,
                burp_enabled=args.burp,
                burp_approved=burp_approved,
                burp_mcp_url=args.burp_mcp_url,
                program_policy=program_policy,
            )
        finally:
            _clear_sensitive_runtime(orch)
        judge = VerificationJudge()
        verification = run_result.get("verification", {}) or {}
        if not verification:
            verification = judge.evaluate(
                target=args.target,
                profile=args.profile,
                report_md=run_result.get("report_md", ""),
                evidence=orch.evidence,
                kg=orch.kg,
            )
        paths = judge.write_outputs_to_dir(
            target=args.target,
            result=verification,
            out_dir=Path(run_result.get("output_dir", ".")),
        )
        print(json.dumps({"verification": verification, "paths": paths}, indent=2, ensure_ascii=True))
        score = int(verification.get("final_score", 0))
        return 0 if score >= args.min_score else 2

    if args.command == "mcp-audit":
        runner = MCPAuditRunner(profile=args.profile, max_steps=args.max_steps)
        log.info("starting mcp audit", extra={"target": args.target, "profile": args.profile})
        audit_result = runner.run(
            target=args.target,
            instruction=args.instruction,
            max_steps=args.max_steps,
        )
        judge = VerificationJudge()
        judge.budget = getattr(runner, "llm_usage_budget", None)
        verification = judge.evaluate(
            target=args.target,
            profile=args.profile,
            report_md=audit_result.get("report_md", ""),
            evidence=runner.evidence,
            kg=runner.kg,
        )
        paths = judge.write_outputs_to_dir(
            target=args.target,
            result=verification,
            out_dir=Path(audit_result.get("output_dir", ".")),
        )
        target_root = Path(audit_result.get("target_root", "."))
        latest_files = [
            "mcp_audit.md",
            "mcp_evidence.json",
            "runlog.json",
            "runlog.summary.md",
            "snapshot.json",
            "metrics.json",
        ]
        for path_str in paths.values():
            src = Path(path_str)
            if src.exists():
                latest_files.append(src.name)
        MCPAuditRunner.sync_latest_artifacts(
            target_root=target_root,
            out_dir=Path(audit_result.get("output_dir", ".")),
            file_names=latest_files,
        )
        print(
            json.dumps(
                {
                    "audit": {
                        "report_md_path": audit_result.get("report_md_path"),
                        "evidence_json_path": audit_result.get("evidence_json_path"),
                        "runlog_path": audit_result.get("runlog_path"),
                        "steps_run": audit_result.get("steps_run"),
                    },
                    "verification": verification,
                    "paths": paths,
                },
                indent=2,
                ensure_ascii=True,
            )
        )
        score = int(verification.get("final_score", 0))
        return 0 if score >= args.min_score else 2

    if args.command == "install":
        tools = args.tool or None
        results = install_all(tools=tools)
        for name, status in results.items():
            mark = "✓" if status in ("ok", "skip") else "✗"
            print(f"  {mark} {name}: {status}")
        failed = [k for k, v in results.items() if v == "fail"]
        return 1 if failed else 0

    if args.command == "check":
        status = check_all()
        for name, installed in status.items():
            mark = "✓" if installed else "✗"
            print(f"  {mark} {name}")
        missing = [k for k, v in status.items() if not v]
        if missing:
            print(f"\n  missing: {', '.join(missing)}")
            print("  run: sage install")
        return 0

    if args.command == "llm-check":
        role_prefix = {
            "shared": "SAGE_LLM",
            "planner": "SAGE_PLANNER_LLM",
            "verify": "SAGE_VERIFY_LLM",
            "review": "SAGE_REVIEW_PRIMARY_LLM",
            "poc": "SAGE_POC_LLM",
            "chat": "SAGE_CHAT_LLM",
        }[args.role]
        client = LLMClient.from_env(role_prefix)
        try:
            configured = {
                "role": args.role,
                "provider": client.provider,
                "base_url": client.base_url,
                "model": client.model,
            }
            resolved_provider, resolved_base_url, resolved_model = client._resolve_runtime_config()
            result = client.generate_json(
                system_prompt=(
                    "You are a strict JSON generator. "
                    "Always reply with one JSON object only."
                ),
                user_prompt=(
                    "Return JSON with keys: ok (boolean), model (string), "
                    "provider (string)."
                ),
            )
            print(
                json.dumps(
                    {
                        "ok": True,
                        "configured": configured,
                        "resolved": {
                            "provider": resolved_provider,
                            "base_url": resolved_base_url,
                            "model": resolved_model,
                        },
                        "response": result,
                    },
                    indent=2,
                    ensure_ascii=True,
                )
            )
            return 0
        except LLMClientError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2, ensure_ascii=True))
            return 2

    if args.command == "tui":
        _warmup_local_llms()
        run_tui(target=args.target)
        return 0

    if args.command == "handoff":
        store = HandoffStore(root=args.handoff_dir)
        if args.handoff_command == "list":
            for path in store.list_handoffs():
                print(path.name)
            return 0
        if args.handoff_command == "show":
            finding_dir = store.root / args.finding_id
            if not finding_dir.exists():
                print(f"handoff not found: {args.finding_id}")
                return 2
            for name in ["01_candidate.md", "02_validation.md", "03_poc_plan.md", "04_poc_result.md"]:
                path = finding_dir / name
                if path.exists():
                    print(f"\n===== {name} =====\n")
                    print(path.read_text(encoding="utf-8"))
            return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
