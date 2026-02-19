import argparse
import sys

from sage.core.orchestrator import SAGECoreOrchestrator
from sage.registry.loader import load_tools_manifest
from sage.utils.logger import get_logger


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sage", description="SAGE security orchestrator (scaffold)")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="run a target workflow")
    run_p.add_argument("target", help="target hostname or URL")
    run_p.add_argument("--profile", default="safe", choices=["safe", "normal", "exploit"], help="policy profile")

    sub.add_parser("tools", help="list registered tools")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    log = get_logger(__name__)

    if args.command == "tools":
        manifest = load_tools_manifest()
        for name, meta in manifest.get("tools", {}).items():
            summary = meta.get("summary", "")
            print(f"{name}\t{summary}")
        return 0

    if args.command == "run":
        orch = SAGECoreOrchestrator(profile=args.profile)
        log.info("starting session", extra={"target": args.target, "profile": args.profile})
        orch.run(target=args.target)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
