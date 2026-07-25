from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from sage.registry.loader import load_tools_manifest
from sage.utils.logger import get_logger

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_BIN_DIR = _PROJECT_ROOT / ".tools" / "bin"
_REPOS_DIR = _PROJECT_ROOT / ".tools" / "repos"
_WORDLISTS_DIR = _PROJECT_ROOT / ".tools" / "wordlists"

_STATUS_OK = "ok"
_STATUS_SKIP = "skip"
_STATUS_FAIL = "fail"
_WRAPPER_MANAGED_METHODS = {"go", "cargo", "git", "download"}


def _has(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def _run(args: list[str], **kwargs) -> bool:
    try:
        result = subprocess.run(args, check=False, capture_output=True, text=True, **kwargs)
        return result.returncode == 0
    except FileNotFoundError:
        return False


def _install_go(package: str) -> str:
    if not _has("go"):
        return _STATUS_FAIL
    return _STATUS_OK if _run(["go", "install", "-v", package]) else _STATUS_FAIL


def _go_bin_dir() -> Path | None:
    try:
        result = subprocess.run(["go", "env", "GOPATH"], check=False, capture_output=True, text=True)
    except FileNotFoundError:
        return None
    if result.returncode != 0:
        return None
    gopath = (result.stdout or "").strip()
    if not gopath:
        return None
    return Path(gopath) / "bin"


def _install_cargo(package: str) -> str:
    if not _has("cargo"):
        return _STATUS_FAIL
    return _STATUS_OK if _run(["cargo", "install", "--locked", package]) else _STATUS_FAIL


def _cargo_bin_dir() -> Path:
    cargo_home = Path.home() / ".cargo"
    return Path(os.environ.get("CARGO_HOME", str(cargo_home))).expanduser() / "bin"


def _write_wrapper(wrapper_name: str, target_path: Path) -> None:
    _BIN_DIR.mkdir(parents=True, exist_ok=True)
    wrapper = _BIN_DIR / wrapper_name
    wrapper.write_text(f"#!/usr/bin/env bash\nexec \"{target_path}\" \"$@\"\n", encoding="utf-8")
    wrapper.chmod(0o755)


def _install_pip(package: str) -> str:
    pip = [sys.executable, "-m", "pip"]
    result = subprocess.run(pip + ["--version"], capture_output=True)
    if result.returncode != 0:
        return _STATUS_FAIL
    return _STATUS_OK if _run(pip + ["install", "--quiet", package]) else _STATUS_FAIL


def _install_apt(package: str) -> str:
    if not _has("apt-get"):
        return _STATUS_FAIL
    return _STATUS_OK if _run(["sudo", "apt-get", "install", "-y", "--quiet", package]) else _STATUS_FAIL


def _install_gem(package: str) -> str:
    if not _has("gem"):
        return _STATUS_FAIL
    return _STATUS_OK if _run(["gem", "install", package, "--quiet"]) else _STATUS_FAIL


def _install_download(url: str, bin_name: str) -> str:
    try:
        import urllib.request
        _BIN_DIR.mkdir(parents=True, exist_ok=True)
        dest = _BIN_DIR / bin_name
        urllib.request.urlretrieve(url, dest)
        dest.chmod(0o755)
        return _STATUS_OK
    except Exception:
        return _STATUS_FAIL


def _install_git(repo: str, requirements: str | None, bin_name: str, entrypoint: str) -> str:
    if not _has("git"):
        return _STATUS_FAIL
    _REPOS_DIR.mkdir(parents=True, exist_ok=True)
    repo_dir = _REPOS_DIR / bin_name
    if not repo_dir.exists():
        if not _run(["git", "clone", "--quiet", repo, str(repo_dir)]):
            return _STATUS_FAIL
    if requirements:
        req_path = repo_dir / requirements
        if req_path.exists():
            _run([sys.executable, "-m", "pip", "install", "--quiet", "-r", str(req_path)])
    _BIN_DIR.mkdir(parents=True, exist_ok=True)
    wrapper = _BIN_DIR / bin_name
    entrypoint_path = repo_dir / entrypoint
    wrapper.write_text(
        f"#!/usr/bin/env bash\nexec {sys.executable} \"{entrypoint_path}\" \"$@\"\n"
    )
    wrapper.chmod(0o755)
    return _STATUS_OK


def _install_wordlists(manifest: dict) -> str:
    wl = manifest.get("wordlists", {}).get("common", {})
    system_path = wl.get("system_path", "")
    if system_path and Path(system_path).exists():
        return _STATUS_SKIP
    local_path = _PROJECT_ROOT / wl.get("local_path", ".tools/wordlists/common.txt")
    if local_path.exists():
        return _STATUS_SKIP
    url = wl.get("url", "")
    if not url:
        return _STATUS_FAIL
    local_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        import urllib.request
        urllib.request.urlretrieve(url, local_path)
        return _STATUS_OK
    except Exception:
        return _STATUS_FAIL


def install_tool(name: str, meta: dict) -> str:
    install = meta.get("install", {})
    method = install.get("method", "")
    bin_name = install.get("bin") or name
    wrapper_path = _BIN_DIR / bin_name

    # wrapper-managed tools should prefer project-local binaries over system conflicts
    if method == "system":
        if _has(bin_name) or wrapper_path.exists():
            return _STATUS_SKIP
    elif method in _WRAPPER_MANAGED_METHODS:
        if wrapper_path.exists():
            return _STATUS_SKIP
    else:
        if _has(bin_name) or wrapper_path.exists():
            return _STATUS_SKIP

    if method == "go":
        status = _install_go(install["package"])
        if status == _STATUS_OK:
            go_bin_dir = _go_bin_dir()
            actual_bin = install.get("actual_bin") or bin_name
            if go_bin_dir:
                target = go_bin_dir / actual_bin
                if target.exists():
                    _write_wrapper(bin_name, target)

    elif method == "cargo":
        status = _install_cargo(install["package"])
        if status == _STATUS_OK:
            actual_bin = install.get("actual_bin") or bin_name
            target = _cargo_bin_dir() / actual_bin
            if target.exists():
                _write_wrapper(bin_name, target)

    elif method == "pip":
        status = _install_pip(install["package"])

    elif method == "apt":
        status = _install_apt(install["package"])
        if status != _STATUS_OK:
            fallback = install.get("fallback", {})
            if fallback.get("method") == "gem":
                status = _install_gem(fallback["package"])

    elif method == "gem":
        status = _install_gem(install["package"])

    elif method == "download":
        status = _install_download(install["url"], bin_name)

    elif method == "git":
        status = _install_git(
            repo=install["repo"],
            requirements=install.get("requirements"),
            bin_name=bin_name,
            entrypoint=install.get("entrypoint", f"{bin_name}.py"),
        )
    elif method == "system":
        status = _STATUS_SKIP if _has(bin_name) else _STATUS_FAIL
    else:
        status = _STATUS_FAIL

    return status


def install_all(tools: list[str] | None = None) -> dict[str, str]:
    log = get_logger(__name__)
    manifest = load_tools_manifest()
    all_tools = manifest.get("tools", {})
    targets = {k: v for k, v in all_tools.items() if tools is None or k in tools}

    results: dict[str, str] = {}
    for name, meta in targets.items():
        log.info("installing %s ...", name)
        status = install_tool(name, meta)
        results[name] = status
        log.info("%s -> %s", name, status)

    wl_status = _install_wordlists(manifest)
    results["wordlists/common"] = wl_status
    log.info("wordlists/common -> %s", wl_status)

    return results


def check_all() -> dict[str, bool]:
    manifest = load_tools_manifest()
    status: dict[str, bool] = {}
    for name, meta in manifest.get("tools", {}).items():
        bin_name = meta.get("install", {}).get("bin") or name
        method = meta.get("install", {}).get("method", "")
        if method == "system":
            installed = (_BIN_DIR / bin_name).exists() or _has(bin_name)
        elif method in _WRAPPER_MANAGED_METHODS:
            installed = (_BIN_DIR / bin_name).exists()
        else:
            installed = (_BIN_DIR / bin_name).exists() or _has(bin_name)
        status[name] = installed
    wl = manifest.get("wordlists", {}).get("common", {})
    system_ok = Path(wl.get("system_path", "")).exists()
    local_ok = (_PROJECT_ROOT / wl.get("local_path", "")).exists()
    status["wordlists/common"] = system_ok or local_ok
    return status
