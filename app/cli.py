import argparse
import json
import sys
from pathlib import Path

from sage.core.orchestrator import SAGECoreOrchestrator
from sage.core.verifier import VerificationJudge
from sage.app.installer import install_all, check_all
from sage.app.tui import run_tui
from sage.llm.client import LLMClient, LLMClientError
from sage.registry.loader import load_tools_manifest
from sage.utils.logger import get_logger


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sage", description="SAGE security orchestrator (scaffold)")
    sub = parser.add_subparsers(dest="command", required=False)

    run_p = sub.add_parser("run", help="run a target workflow")
    run_p.add_argument("target", help="target hostname, URL, or local repository path")
    run_p.add_argument("--profile", default="safe", choices=["safe", "normal", "exploit"], help="policy profile")
    run_p.add_argument("--scan-mode", default="balanced", choices=["quick", "balanced", "deep"], help="scan depth mode")
    run_p.add_argument("--instruction", default="", help="operator instruction to steer adaptive planning")
    run_p.add_argument("--force", action="store_true", help="allow destructive/high-risk steps")
    run_p.add_argument("--resume", action="store_true", help="resume from snapshot if present")
    run_p.add_argument("--scenario", default="default", help="scenario key from registry/scenarios.yaml")
    run_p.add_argument("--scope", action="append", default=[], help="additional allowlist scope rule (supports wildcard/CIDR)")

    verify_p = sub.add_parser("verify", help="run workflow and perform AI verification")
    verify_p.add_argument("target", help="target hostname, URL, or local repository path")
    verify_p.add_argument("--profile", default="safe", choices=["safe", "normal", "exploit"], help="policy profile")
    verify_p.add_argument("--min-score", type=int, default=70, help="minimum score threshold")
    verify_p.add_argument("--scan-mode", default="balanced", choices=["quick", "balanced", "deep"], help="scan depth mode")
    verify_p.add_argument("--instruction", default="", help="operator instruction to steer adaptive planning")
    verify_p.add_argument("--force", action="store_true", help="allow destructive/high-risk steps")
    verify_p.add_argument("--resume", action="store_true", help="resume from snapshot if present")
    verify_p.add_argument("--scenario", default="default", help="scenario key from registry/scenarios.yaml")
    verify_p.add_argument("--scope", action="append", default=[], help="additional allowlist scope rule (supports wildcard/CIDR)")

    sub.add_parser("tools", help="list registered tools")

    install_p = sub.add_parser("install", help="install tools defined in tools.yaml")
    install_p.add_argument("tool", nargs="*", help="specific tool names to install (default: all)")

    sub.add_parser("check", help="check which tools are installed")
    sub.add_parser("llm-check", help="check local LLM connectivity and JSON output")

    tui_p = sub.add_parser("tui", help="open local terminal dashboard")
    tui_p.add_argument("target", nargs="?", default="localhost", help="target to inspect artifacts")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    log = get_logger(__name__)

    if args.command is None:
        run_tui()
        return 0

    if args.command == "tools":
        manifest = load_tools_manifest()
        for name, meta in manifest.get("tools", {}).items():
            summary = meta.get("summary", "")
            print(f"{name}\t{summary}")
        return 0

    if args.command == "run":
        orch = SAGECoreOrchestrator(profile=args.profile)
        log.info("starting session", extra={"target": args.target, "profile": args.profile})
        orch.run(
            target=args.target,
            force=args.force,
            resume=args.resume,
            scenario=args.scenario,
            scope_allowlist=args.scope,
            scan_mode=args.scan_mode,
            instruction=args.instruction,
        )
        return 0

    if args.command == "verify":
        orch = SAGECoreOrchestrator(profile=args.profile)
        log.info("starting verification session", extra={"target": args.target, "profile": args.profile})
        run_result = orch.run(
            target=args.target,
            force=args.force,
            resume=args.resume,
            scenario=args.scenario,
            scope_allowlist=args.scope,
            scan_mode=args.scan_mode,
            instruction=args.instruction,
        )
        judge = VerificationJudge()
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
        client = LLMClient()
        try:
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
            print(json.dumps({"ok": True, "response": result}, indent=2, ensure_ascii=True))
            return 0
        except LLMClientError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2, ensure_ascii=True))
            return 2

    if args.command == "tui":
        run_tui(target=args.target)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
