from pathlib import Path


def test_release_assets_exist():
    root = Path(__file__).resolve().parents[2]

    assert (root / ".env.codex-claude.example").exists()
    assert (root / "Dockerfile").exists()
    assert (root / "scripts" / "release_check.sh").exists()
    assert (root / "scripts" / "quality_gate.sh").exists()
    assert (root / ".github" / "workflows" / "quality.yml").exists()
    assert (root / ".github" / "workflows" / "external-benchmark.yml").exists()
