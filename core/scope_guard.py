from __future__ import annotations

import ipaddress
import socket
import threading
import re
from dataclasses import dataclass, field
from fnmatch import fnmatch
from typing import Callable
from urllib.parse import urlparse


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    host: str
    resolved_ips: tuple[str, ...] = ()
    reason: str = ""


@dataclass
class ScopeGuard:
    resolver: Callable[..., list[tuple]] = field(default=socket.getaddrinfo, repr=False)
    pin_dns: bool = True
    _dns_pins: dict[str, frozenset[str]] = field(default_factory=dict, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    denied_hosts: tuple[str, ...] = ()
    allowed_url_patterns: tuple[str, ...] = ()
    denied_url_patterns: tuple[str, ...] = ()

    def configure_denials(
        self,
        *,
        hosts: list[str] | tuple[str, ...] = (),
        allowed_url_patterns: list[str] | tuple[str, ...] = (),
        url_patterns: list[str] | tuple[str, ...] = (),
    ) -> None:
        self.denied_hosts = tuple(str(item).strip().lower() for item in hosts if str(item).strip())
        self.allowed_url_patterns = tuple(
            str(item).strip() for item in allowed_url_patterns if str(item).strip()
        )
        self.denied_url_patterns = tuple(str(item).strip() for item in url_patterns if str(item).strip())

    def _program_denial_reason(self, target: str) -> str:
        parsed = urlparse(target if "://" in target else f"http://{target}")
        host = self._extract_host(target)
        denied_host_rules, denied_networks = self._rules(list(self.denied_hosts))
        if self._matches_host(host, denied_host_rules, denied_networks):
            return "program_policy_excluded_host"
        normalized_url = target if "://" in target else f"http://{target}"
        path_query = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        for pattern in self.denied_url_patterns:
            if pattern.startswith("regex:"):
                try:
                    if re.search(pattern[6:], normalized_url):
                        return "program_policy_excluded_url"
                except re.error:
                    return "program_policy_invalid_url_pattern"
            elif fnmatch(normalized_url, pattern) or fnmatch(path_query, pattern):
                return "program_policy_excluded_url"
        if self.allowed_url_patterns and not any(
            fnmatch(normalized_url, pattern) or fnmatch(path_query, pattern)
            for pattern in self.allowed_url_patterns
        ):
            return "program_policy_url_not_allowed"
        return ""

    @staticmethod
    def _extract_host(target: str) -> str:
        parsed = urlparse(target if "://" in target else f"http://{target}")
        return (parsed.hostname or target).strip().rstrip(".").lower()

    @staticmethod
    def _rule_host(rule: str) -> str:
        value = str(rule or "").strip()
        if not value:
            return ""
        if "://" in value:
            return (urlparse(value).hostname or "").strip().rstrip(".").lower()
        if value.startswith("[") and "]" in value:
            return value[1 : value.index("]")].lower()
        try:
            ipaddress.ip_network(value, strict=False)
            return value.lower()
        except ValueError:
            pass
        if value.count(":") == 1 and value.rsplit(":", 1)[1].isdigit():
            value = value.rsplit(":", 1)[0]
        return value.rstrip(".").lower()

    @classmethod
    def _rules(cls, allowlist: list[str] | None) -> tuple[list[str], list[ipaddress._BaseNetwork]]:
        host_rules: list[str] = []
        networks: list[ipaddress._BaseNetwork] = []
        for raw_rule in allowlist or []:
            rule = cls._rule_host(str(raw_rule))
            if not rule:
                continue
            try:
                networks.append(ipaddress.ip_network(rule, strict=False))
            except ValueError:
                host_rules.append(rule)
        return host_rules, networks

    @staticmethod
    def _matches_host(host: str, rules: list[str], networks: list[ipaddress._BaseNetwork]) -> bool:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return any(fnmatch(host, rule) for rule in rules)
        return any(address.version == network.version and address in network for network in networks)

    def allow(self, target: str, allowlist: list[str] | None = None) -> bool:
        if self._program_denial_reason(target):
            return False
        host = self._extract_host(target)
        host_rules, networks = self._rules(allowlist)
        if not host_rules and not networks:
            return True
        return self._matches_host(host, host_rules, networks)

    def _resolve(self, host: str, port: int | None) -> tuple[str, ...]:
        try:
            records = self.resolver(host, port or 0, type=socket.SOCK_STREAM)
        except (OSError, TypeError, ValueError):
            return ()
        addresses: set[str] = set()
        for record in records:
            try:
                addresses.add(str(ipaddress.ip_address(record[4][0])))
            except (IndexError, TypeError, ValueError):
                continue
        return tuple(sorted(addresses))

    def evaluate(self, target: str, allowlist: list[str] | None = None) -> ScopeDecision:
        """Validate hostname rules, resolved IP safety, and run-local DNS pinning."""
        parsed = urlparse(target if "://" in target else f"http://{target}")
        host = self._extract_host(target)
        program_denial = self._program_denial_reason(target)
        if program_denial:
            return ScopeDecision(False, host, reason=program_denial)
        host_rules, networks = self._rules(allowlist)
        if not host_rules and not networks:
            return ScopeDecision(True, host)

        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        if literal is not None:
            allowed = self._matches_host(host, host_rules, networks)
            return ScopeDecision(
                allowed,
                host,
                (str(literal),),
                "ip_not_allowlisted" if not allowed else "",
            )

        resolved = self._resolve(host, parsed.port)
        if not resolved:
            return ScopeDecision(False, host, reason="dns_resolution_failed")

        hostname_allowed = any(fnmatch(host, rule) for rule in host_rules)
        addresses = [ipaddress.ip_address(raw_ip) for raw_ip in resolved]
        resolved_by_network = bool(networks) and all(
            any(
                address.version == network.version and address in network
                for network in networks
            )
            for address in addresses
        )
        if not hostname_allowed and not resolved_by_network:
            return ScopeDecision(False, host, resolved, "hostname_not_allowlisted")

        explicitly_local = host == "localhost" and any(rule == "localhost" for rule in host_rules)
        for address in addresses:
            network_allowed = any(
                address.version == network.version and address in network for network in networks
            )
            if not address.is_global and not network_allowed and not explicitly_local:
                return ScopeDecision(False, host, resolved, "resolved_ip_not_allowlisted")

        if self.pin_dns:
            current = frozenset(resolved)
            with self._lock:
                pinned = self._dns_pins.get(host)
                if pinned is None:
                    self._dns_pins[host] = current
                elif current != pinned:
                    return ScopeDecision(False, host, resolved, "dns_pin_mismatch")
        return ScopeDecision(True, host, resolved)

    def allow_resolved(self, target: str, allowlist: list[str] | None = None) -> bool:
        return self.evaluate(target, allowlist).allowed

    def clear_dns_pins(self) -> None:
        with self._lock:
            self._dns_pins.clear()
