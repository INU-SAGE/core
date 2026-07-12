from __future__ import annotations

from sage.core.sast_scanner import scan_source


def _cats(hints):
    return {h["value"].split(":")[1] for h in hints}


def test_detects_kepco_style_unescaped_template():
    hints = scan_source('<w2:textbox id="k" escape="false" tagname="strong"/>', "ui/COM004.xml")
    assert any(":template_unescaped:escape_false:" in h["value"] for h in hints)


def test_dom_xss_sink_with_taint_source_is_higher_confidence():
    tainted = scan_source("el.innerHTML = location.hash", "app.js")
    plain = scan_source("el.innerHTML = greeting", "app.js")
    assert tainted[0]["confidence"] > plain[0]["confidence"]
    assert "dom_xss" in _cats(tainted)


def test_detects_code_exec_and_deserialization():
    hints = scan_source("os.system(cmd)\npickle.loads(blob)\neval(x)", "h.py")
    cats = _cats(hints)
    assert "code_exec" in cats
    assert "deserialization" in cats


def test_yaml_safe_loader_is_not_flagged():
    assert scan_source("yaml.load(data, Loader=yaml.SafeLoader)", "s.py") == []
    assert "deserialization" in _cats(scan_source("yaml.load(data)", "s.py"))


def test_value_includes_file_and_line():
    hints = scan_source("\n\ndocument.write(userInput)", "x.js")
    assert hints[0]["value"] == "sink:dom_xss:document_write:x.js:3"


def test_benign_source_yields_nothing():
    assert scan_source("const total = a + b;\nreturn total;", "calc.js") == []
