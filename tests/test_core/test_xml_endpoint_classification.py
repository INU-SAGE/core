"""Created: 2026-09-24 18:40 KST.
Purpose: Guard XML body probe routing against static .xml documents.
Input/output: URL lists to injection_points; expects only XML API routes to yield raw body points.
Dependencies: sage.core.planner_payloads.
"""

from sage.core.planner_payloads import injection_points


def test_static_xml_document_is_not_a_raw_body_injection_point():
    points = injection_points(
        ["http://t/sitemap.xml", "http://t/robots.txt", "http://t/soap_service", "http://t/api/xml"],
        [],
    )
    assert [(point["url"], point["location"]) for point in points] == [
        ("http://t/soap_service", "raw"),
        ("http://t/api/xml", "raw"),
    ]
