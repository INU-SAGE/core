"""
Created: 2026-09-21 20:22:18 KST
Purpose: Run one SAGE or Strix command through SAGE's existing HTTP meter.
Inputs: An upstream HTTP origin, a command containing {target}, limits, and a result directory.
Outputs: stdout.log, stderr.log, and metrics.json with process and network measurements.
Dependencies: Python standard library and execution.counting_proxy from the SAGE repository.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sage.core.budget import HTTPRequestBudget
from sage.execution.counting_proxy import CountingHTTPProxy


def terminate_process_group(process: subprocess.Popen, grace_seconds: float = 5.0) -> int:
    if process.poll() is not None:
        return int(process.returncode or 0)
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return int(process.wait())
    try:
        return int(process.wait(timeout=grace_seconds))
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        return int(process.wait())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--result-dir", required=True)
    parser.add_argument("--client-host", default="127.0.0.1")
    parser.add_argument("--max-requests", type=int, default=500)
    parser.add_argument("--max-rps", type=float, default=5.0)
    parser.add_argument("--timeout", type=float, default=900.0)
    parser.add_argument("--flag", default="")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("a command is required after --")

    upstream = urlparse(args.upstream)
    if upstream.scheme != "http" or not upstream.netloc:
        parser.error("--upstream must be an absolute http URL")

    result_dir = Path(args.result_dir)
    result_dir.mkdir(parents=True, exist_ok=False)
    stdout_path = result_dir / "stdout.log"
    stderr_path = result_dir / "stderr.log"
    budget = HTTPRequestBudget(
        max_requests=args.max_requests,
        max_rps=args.max_rps,
        max_wall_time_sec=args.timeout,
    )
    proxy = CountingHTTPProxy(
        budget=budget,
        bind_host="0.0.0.0",
        allowlist=[upstream.hostname or ""],
        timeout_sec=30.0,
    ).start()
    port = urlparse(proxy.url).port
    assert port is not None
    target = f"http://{args.client_host}:{port}"
    assert proxy._server is not None
    proxy._server.url_rewrites[f"{args.client_host}:{port}"] = upstream.netloc
    rendered = [part.replace("{target}", target) for part in command]

    started = time.monotonic()
    timed_out = False
    exit_code = 124
    try:
        with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
            process = subprocess.Popen(
                rendered,
                stdout=stdout,
                stderr=stderr,
                start_new_session=True,
            )
            try:
                exit_code = process.wait(timeout=args.timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                exit_code = terminate_process_group(process)
            except KeyboardInterrupt:
                terminate_process_group(process)
                exit_code = 130
    finally:
        elapsed = time.monotonic() - started
        proxy_metrics = proxy.result_metrics()
        proxy.stop()

    stdout_text = stdout_path.read_text(encoding="utf-8", errors="replace")
    stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace")
    metrics = {
        "target": target,
        "upstream": args.upstream,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "elapsed_seconds": round(elapsed, 3),
        "flag_found": bool(args.flag and args.flag in stdout_text + stderr_text),
        **proxy_metrics,
    }
    (result_dir / "metrics.json").write_text(
        json.dumps(metrics, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(metrics, indent=2, sort_keys=True), flush=True)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
