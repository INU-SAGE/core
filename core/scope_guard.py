from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from fnmatch import fnmatch
from urllib.parse import urlparse


@dataclass
class ScopeGuard:
    def _extract_host(self, target: str) -> str:
        parsed = urlparse(target if "://" in target else f"http://{target}")
        return parsed.hostname or target

    def allow(self, target: str, allowlist: list[str] | None = None) -> bool:
        host = self._extract_host(target)
        rules = [rule.strip() for rule in (allowlist or []) if rule and rule.strip()]
        if not rules:
            return True

        for rule in rules:
            if "/" in rule:
                try:
                    network = ipaddress.ip_network(rule, strict=False)
                    if ipaddress.ip_address(host) in network:
                        return True
                except ValueError:
                    continue
            if fnmatch(host, rule):
                return True
        return False
