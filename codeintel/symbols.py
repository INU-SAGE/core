from __future__ import annotations

from functools import lru_cache


class SymbolSearcher:
    _RISK_TOKENS: dict[str, int] = {
        "auth": 4,
        "login": 4,
        "token": 4,
        "secret": 5,
        "password": 5,
        "jwt": 4,
        "session": 3,
        "cookie": 3,
        "exec": 5,
        "system": 5,
        "command": 4,
        "shell": 5,
        "subprocess": 5,
        "sql": 4,
        "query": 2,
        "deserialize": 5,
        "pickle": 5,
        "yaml": 3,
        "upload": 3,
        "admin": 2,
    }

    def search(self, index: dict, query: str, limit: int = 20) -> list[dict]:
        needle = (query or "").strip().lower()
        if not needle:
            return []

        exact: list[dict] = []
        partial: list[dict] = []
        for symbol in index.get("symbols", []):
            name = str(symbol.get("name", "")).lower()
            if not name:
                continue
            if name == needle:
                enriched = {**symbol, "risk_score": self._risk_score(name), "match_score": 3}
                exact.append(enriched)
            elif needle in name:
                enriched = {**symbol, "risk_score": self._risk_score(name), "match_score": 2}
                partial.append(enriched)

        ranked = exact + partial
        ranked.sort(
            key=lambda item: (
                -int(item.get("match_score", 0)),
                -int(item.get("risk_score", 0)),
                str(item.get("path", "")),
                int(item.get("line", 0)),
            )
        )
        return ranked[:limit]

    def top_risky_symbols(self, index: dict, limit: int = 20) -> list[dict]:
        ranked: list[dict] = []
        for symbol in index.get("symbols", []):
            name = str(symbol.get("name", "")).lower()
            if not name:
                continue
            risk_score = self._risk_score(name)
            if risk_score <= 0:
                continue
            ranked.append({**symbol, "risk_score": risk_score})
        ranked.sort(
            key=lambda item: (
                -int(item.get("risk_score", 0)),
                str(item.get("path", "")),
                int(item.get("line", 0)),
            )
        )
        return ranked[:limit]

    @staticmethod
    @lru_cache(maxsize=8192)
    def _risk_score(name: str) -> int:
        lowered = (name or "").lower()
        score = 0
        for token, weight in SymbolSearcher._RISK_TOKENS.items():
            if token in lowered:
                score += weight
        return score
