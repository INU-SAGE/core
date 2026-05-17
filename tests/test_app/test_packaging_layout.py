import importlib


def test_sage_namespace_shim_exposes_core_and_app_modules():
    core_module = importlib.import_module("sage.core.verifier")
    app_module = importlib.import_module("sage.app.cli")

    assert core_module.VerificationJudge is not None
    assert app_module.main is not None
