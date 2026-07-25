from pathlib import Path

from sage.app import installer


def test_cargo_installer_uses_locked_crate(monkeypatch):
    calls: list[list[str]] = []
    monkeypatch.setattr(installer, "_has", lambda command: command == "cargo")
    monkeypatch.setattr(
        installer,
        "_run",
        lambda command, **kwargs: calls.append(command) or True,
    )

    assert installer._install_cargo("dalfox") == "ok"
    assert calls == [["cargo", "install", "--locked", "dalfox"]]


def test_cargo_bin_dir_honors_cargo_home(monkeypatch, tmp_path):
    monkeypatch.setenv("CARGO_HOME", str(tmp_path / "cargo-home"))
    assert installer._cargo_bin_dir() == Path(tmp_path / "cargo-home" / "bin")
