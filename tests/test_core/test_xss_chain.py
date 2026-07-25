from __future__ import annotations

from sage.core.xss_chain import build_xss_exfil_params, select_report_form


def test_selects_same_origin_report_form_and_maps_url_field():
    forms = [
        {"action": "/search", "method": "GET", "fields": ["q"], "source_url": "http://app/"},
        {"action": "/report", "method": "POST", "fields": ["url"], "source_url": "http://app/report"},
    ]
    selected = select_report_form(forms, "http://app/vuln?q=x")
    assert selected == {
        "report_url": "http://app/report",
        "report_param": "url",
        "report_method": "POST",
        "report_source_url": "http://app/report",
    }


def test_rejects_cross_origin_or_non_report_forms():
    assert select_report_form(
        [{"action": "http://evil/report", "fields": ["url"], "source_url": "http://app/"}],
        "http://app/vuln",
    ) is None
    assert build_xss_exfil_params(
        "http://app/vuln", "q", [{"action": "/search", "fields": ["q"], "source_url": "http://app/"}]
    ) is None
