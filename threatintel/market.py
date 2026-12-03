"""Watchlist matching: which publicly traded companies does a text mention?"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .config import Watchlist


@dataclass(frozen=True)
class CompanyHit:
    ticker: str      # "" for private companies
    name: str        # the alias that matched
    position: int


class WatchlistMatcher:
    def __init__(self, watchlist: Watchlist):
        self._patterns: list[tuple[str, str, re.Pattern[str]]] = []
        for ticker, aliases in watchlist.companies.items():
            for alias in aliases:
                self._patterns.append((ticker, alias, self._compile(alias)))
        for name in watchlist.private:
            self._patterns.append(("", name, self._compile(name)))

    @staticmethod
    def _compile(alias: str) -> re.Pattern[str]:
        # Case-sensitive whole-phrase match: "Apple" yes, "apple" or "Snapple" no.
        return re.compile(r"(?<![A-Za-z0-9])" + re.escape(alias) + r"(?![A-Za-z0-9])")

    def find(self, text: str) -> list[CompanyHit]:
        """One hit per company, ordered by first appearance in the text."""
        best: dict[str, CompanyHit] = {}
        for ticker, alias, pattern in self._patterns:
            match = pattern.search(text or "")
            if not match:
                continue
            key = ticker or f"private:{alias}"
            hit = CompanyHit(ticker, alias, match.start())
            if key not in best or hit.position < best[key].position:
                best[key] = hit
        return sorted(best.values(), key=lambda h: h.position)

    def tickers(self, text: str) -> list[str]:
        return [h.ticker for h in self.find(text) if h.ticker]

    def mentions_any(self, text: str) -> bool:
        return any(pattern.search(text or "") for _, _, pattern in self._patterns)
