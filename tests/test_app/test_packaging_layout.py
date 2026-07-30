import importlib
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile


def test_sage_namespace_shim_exposes_core_and_app_modules():
    core_module = importlib.import_module("sage.core.verifier")
    app_module = importlib.import_module("sage.app.cli")

    assert core_module.VerificationJudge is not None
    assert app_module.main is not None


def test_built_wheel_contains_runtime_packages_and_data(tmp_path):
    root = Path(__file__).resolve().parents[2]
    dist = tmp_path / "dist"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            str(root),
            "--no-build-isolation",
            "--no-deps",
            "--wheel-dir",
            str(dist),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr

    wheel = next(dist.glob("sage-*.whl"))
    with ZipFile(wheel) as archive:
        names = set(archive.namelist())

    assert "registry/tools.yaml" in names
    assert "registry/scenarios.yaml" in names
    assert "evalkit/run_eval.py" in names
    assert "evalkit/quality_gate.py" in names
    assert "evalkit/labs/suite.py" in names
    assert "evalkit/labs/negative_suite.py" in names
    assert "evalkit/labs/edge_https_suite.py" in names
    assert "evalkit/targets.example.yaml" in names
    assert "evalkit/external_targets.yaml" in names
    assert "evalkit/lab_matrix.yaml" in names
    assert "evalkit/docker-compose.benchmark.yml" in names
    assert "sage/handoff/templates/codex_to_claude_finding.md" in names
    assert "sage/handoff/examples/xss_candidate.example.md" in names


def test_dockerignore_excludes_env_secrets():
    """.env holds real API keys and the Dockerfile does `COPY . /app`; the build context must
    exclude it so credentials never land in image layers."""
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    dockerignore = (root / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert ".env" in dockerignore
    assert ".env.*" in dockerignore
