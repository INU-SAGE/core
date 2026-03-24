from sage.app import cli


def test_main_without_command_opens_tui(monkeypatch):
    called = {"value": False}

    def _fake_run_tui(target: str = "") -> None:
        called["value"] = True

    monkeypatch.setattr(cli, "run_tui", _fake_run_tui)

    rc = cli.main([])

    assert rc == 0
    assert called["value"] is True
