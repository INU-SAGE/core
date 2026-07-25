from __future__ import annotations

import ipaddress
import socket
import threading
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
