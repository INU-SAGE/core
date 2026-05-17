from pathlib import Path


def test_release_assets_exist():
    root = Path(__file__).resolve().parents[2]

    assert (root / ".env.codex-claude.example").exists()
    assert (root / "Dockerfile").exists()
    assert (root / "scripts" / "release_check.sh").exists()
