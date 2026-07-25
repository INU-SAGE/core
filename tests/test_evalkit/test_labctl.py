from __future__ import annotations

from pathlib import Path

from sage.evalkit.labctl import LabController, load_matrix, resolve_lab_names


def test_lab_matrix_is_loopback_only_and_has_expected_families():
    matrix = load_matrix()
    assert {"juice-shop", "dvwa", "webgoat", "crapi"}.issubset(matrix.labs)
    assert resolve_lab_names(matrix, []) == ["juice-shop", "dvwa"]
    assert resolve_lab_names(matrix, ["extended"]) == list(matrix.extended_labs)
    assert all(spec.availability_url.startswith("http://127.0.0.1:") for spec in matrix.labs.values())


def test_lab_controller_groups_compose_profiles(tmp_path, monkeypatch):
    matrix = load_matrix()
    controller = LabController(matrix, compose_file=tmp_path / "compose.yml", lab_root=tmp_path / "labs")
    calls = []
    monkeypatch.setattr(controller, "_run", lambda command, **kwargs: calls.append((command, kwargs)))

    controller.up(["juice-shop", "dvwa"])

    command = calls[0][0]
    assert command[:4] == ["docker", "compose", "-f", str((tmp_path / "compose.yml").resolve())]
    assert command[-2:] == ["up", "-d"]
    assert command.count("--profile") == 2


def test_external_lab_uses_upstream_compose(tmp_path, monkeypatch):
    matrix = load_matrix()
    controller = LabController(matrix, lab_root=tmp_path / "labs")
    checkout = tmp_path / "crapi"
    compose = checkout / "deploy/docker/docker-compose.yml"
    compose.parent.mkdir(parents=True)
    compose.write_text("services: {}\n", encoding="utf-8")
    calls = []
    monkeypatch.setattr(controller, "_ensure_external_checkout", lambda spec: checkout)
    monkeypatch.setattr(controller, "_run", lambda command, **kwargs: calls.append((command, kwargs)))

    controller.up(["crapi"])

    assert calls[0][0][-3:] == ["up", "-d"] or calls[0][0][-2:] == ["up", "-d"]
    assert str(compose) in calls[0][0]
    assert calls[0][1]["env"]["LISTEN_IP"] == "127.0.0.1"
