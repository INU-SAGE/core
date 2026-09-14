"""Provision two throwaway accounts against a benchmark target and write an
``--identities-file`` (see ``app/cli.py:_load_identities``) so ``authz_probe``/``authz_scorer``
can do real anon+A+B IDOR replay instead of needing an operator to paste cookies by hand.

Reuses ``core.auto_auth.provision_token`` (generic register-then-login, not tied to any one
app) twice. Only usable against authorized local benchmark targets — this script talks
directly to the target, bypassing SAGE's scope/egress guards, so never point it anywhere
but a target you're allowed to hit unauthenticated register/login requests against.
"""

from __future__ import annotations

import argparse
import json
import sys

import requests

from sage.core.auto_auth import provision_token


def _post(base_url: str, timeout: float):
    def post(path: str, body: dict) -> tuple[int, str] | None:
        try:
            resp = requests.post(f"{base_url.rstrip('/')}{path}", json=body, timeout=timeout)
        except requests.RequestException:
            return None
        return resp.status_code, resp.text

    return post


def provision_two_identities(base_url: str, *, timeout: float = 10.0) -> list[dict]:
    """Register+log in two throwaway accounts; return ``[{name, cookies, headers}, ...]``."""
    post = _post(base_url, timeout)
    identities = []
    for name in ("identity_a", "identity_b"):
        result = provision_token(post)
        if result is None:
            raise RuntimeError(f"could not provision {name} against {base_url}")
        identities.append({"name": name, "cookies": {}, "headers": {"Authorization": f"Bearer {result['token']}"}})
    return identities


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url", help="e.g. http://127.0.0.1:3000")
    parser.add_argument("-o", "--out", default="-", help="output path, or '-' for stdout")
    args = parser.parse_args(argv)

    identities = provision_two_identities(args.base_url)
    payload = json.dumps({"identities": identities}, indent=2)
    if args.out == "-":
        print(payload)
    else:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
