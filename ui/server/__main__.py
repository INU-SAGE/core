"""Launcher for the dashboard API.

Defaults to loopback. This process can start scans, so binding it to a routable
address would hand scan execution to anyone who can reach the port; that requires
an explicit --host and the operator accepting the warning below.
"""

from __future__ import annotations

import argparse
import ipaddress
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sage-dashboard", description="SAGE web dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default: loopback)")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--reload", action="store_true", help="reload on source changes")
    args = parser.parse_args(argv)

    try:
        address = ipaddress.ip_address(args.host)
        routable = address.is_global or not (address.is_loopback or address.is_unspecified)
    except ValueError:
        routable = args.host not in {"localhost"}
    if routable or args.host == "0.0.0.0":
        print(
            f"WARNING: binding to {args.host} exposes scan execution to the network. "
            "Use 127.0.0.1 unless the port is firewalled.",
            file=sys.stderr,
        )

    import uvicorn

    uvicorn.run("ui.server.app:app", host=args.host, port=args.port, reload=args.reload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
