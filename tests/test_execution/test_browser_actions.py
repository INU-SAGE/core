from __future__ import annotations

from sage.execution.browser_actions import execute_browser_actions, normalize_browser_actions


def test_normalizer_allows_bounded_user_actions_and_rejects_evaluate():
    actions = normalize_browser_actions(
        [
            {"action": "fill", "selector": "#q", "value": "{{payload}}"},
            {"action": "click", "selector": "#go"},
            {"action": "evaluate", "value": "alert(1)"},
            {"action": "wait", "ms": 999999},
            {"action": "navigate", "value": "/viewer"},
            {"action": "reload"},
            {"action": "navigate", "value": "javascript:alert(1)"},
        ]
    )
    assert [action["action"] for action in actions] == ["fill", "click", "wait", "navigate", "reload"]
    assert actions[2]["ms"] == 2000


def test_executor_substitutes_payload_without_logging_value():
    calls = []

    class _Locator:
        @property
        def first(self):
            return self

        def fill(self, value, timeout):
            calls.append(("fill", value, timeout))

        def press(self, key, timeout):
            calls.append(("press", key, timeout))

    class _Page:
        def locator(self, selector):
            calls.append(("selector", selector))
            return _Locator()

    trace = execute_browser_actions(
        _Page(),
        [
            {"action": "fill", "selector": "#q", "value": "pre-{{payload}}"},
            {"action": "press", "selector": "#q", "key": "Enter"},
        ],
        variables={"payload": "MARKER"},
    )
    assert ("fill", "pre-MARKER", 5000) in calls
    assert all("MARKER" not in item for item in trace)


def test_executor_supports_navigation_and_reload_without_logging_url():
    calls = []

    class _Page:
        url = "https://example.test/editor"

        def goto(self, url, **kwargs):
            calls.append(("goto", url, kwargs))

        def reload(self, **kwargs):
            calls.append(("reload", kwargs))

    trace = execute_browser_actions(
        _Page(),
        [{"action": "navigate", "value": "/viewer"}, {"action": "reload"}],
    )
    assert calls[0][1] == "https://example.test/viewer"
    assert trace == ["0:navigate", "1:reload"]
