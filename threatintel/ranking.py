"""Importance scoring. Deterministic and explainable: a story's score is the
sum of source trust, category weight, severity signals and breadth of coverage.
The LLM's own 1-10 importance rating is blended in later, at digest time."""

from __future__ import annotations

import re
from datetime import datetime

from .models import Article, utcnow

_CATEGORY_WEIGHT = {
    "Vulnerability": 1.5,
    "Threat Actor": 1.5,
    "Breach": 1.5,
    "Malware": 1.0,
    "Market Impact": 1.2,
    "Policy & Law": 0.8,
    "AI": 0.8,
    "Security Research": 0.8,
    "Industry News": 0.6,
    "Technology": 0.3,
}


def _signals(*pairs: tuple[str, float]) -> list[tuple[re.Pattern[str], float]]:
    return [(re.compile(pattern, re.IGNORECASE), weight) for pattern, weight in pairs]


_SIGNALS = _signals(
    (r"actively exploited|exploited in the wild|under active (exploitation|attack)|in-the-wild|"
     r"mass exploitation|being exploited|exploitation (observed|detected|confirmed)", 3.0),
    (r"\bzero[- ]days?\b|\b0-?days?\b", 3.0),
    (r"known exploited vulnerabilities|emergency (patch|update|directive|fix)|out-of-band", 2.0),
    (r"\bcritical\b|CVSS (score )?(of )?(9\.\d|10(\.0)?)\b|maximum[- ]severity", 1.5),
    (r"remote code execution|\bRCE\b|pre-auth|unauthenticated|authentication bypass", 1.5),
    (r"\bransomware\b", 1.5),
    (r"nation[- ]state|state[- ](sponsored|backed)|\bAPT[- ]?\d+\b|espionage|Volt Typhoon|Salt Typhoon|"
     r"Lazarus|Sandworm|Midnight Blizzard", 2.0),
    (r"supply[- ]chain", 2.0),
    (r"critical infrastructure|hospital|healthcare|water (utility|system)|power grid|energy sector|"
     r"telecom|airline|bank(s|ing)?\b", 1.2),
    (r"\b\d+(\.\d+)?\s?(million|billion)\b", 1.0),
    (r"\bdata breach\b|\bbreach(ed)?\b", 1.0),
    (r"proof[- ]of[- ]concept|\bPoC\b|exploit (code )?(released|published|available)", 1.2),
    (r"\bacquir\w+|\bacquisition\b|\bmerger\b|\bIPO\b|\bearnings\b|\b8-K\b|shares (fell|drop|slid|plung|jump|surg)", 1.2),
    (r"\bFortinet|Ivanti|Citrix|Cisco|Palo Alto|SonicWall|VMware|Microsoft Exchange|SharePoint|"
     r"Okta|CrowdStrike|SAP NetWeaver|Oracle E-Business", 0.8),
)
_MAX_SIGNAL_TOTAL = 9.0


def score_article(article: Article, watchlisted: bool = False, now: datetime | None = None) -> float:
    """Importance of a single article, roughly 1 (minor) to 20 (drop everything)."""
    now = now or utcnow()
    score = float(article.source_weight)

    if article.categories:
        score += max(_CATEGORY_WEIGHT.get(c, 0.0) for c in article.categories)

    body = article.text[:2000]
    signal_total = 0.0
    for pattern, weight in _SIGNALS:
        if pattern.search(article.title):
            signal_total += weight
        elif pattern.search(body):
            signal_total += weight * 0.5
    score += min(signal_total, _MAX_SIGNAL_TOTAL)

    if article.kind == "kev":
        score += 4.0            # confirmed exploitation, from the authoritative source
    elif article.kind == "nvd":
        score -= 1.0            # raw CVE record with no evidence of exploitation
    if watchlisted:
        score += 0.75

    age_hours = max(0.0, (now - article.published_at).total_seconds() / 3600.0)
    score += max(0.0, 1.0 - age_hours / 24.0)       # up to +1 for fresh items
    return round(score, 2)


def story_score(articles: list[Article]) -> float:
    """Importance of a cluster: its strongest article plus a coverage bonus."""
    if not articles:
        return 0.0
    best = max(a.score for a in articles)
    distinct_sources = len({a.source for a in articles})
    coverage_bonus = min(distinct_sources - 1, 4) * 1.5
    return round(best + coverage_bonus, 2)
