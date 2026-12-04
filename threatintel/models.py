"""Plain data objects passed between the pipeline stages."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

# posted_feed states
PENDING = 0      # waiting to be posted to #news-feed
POSTED = 1       # posted
SKIPPED = 2      # stored (digest may use it) but deliberately not posted
FILTERED = 3     # judged irrelevant; never posted, never in the digest


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class Article:
    url: str
    title: str
    source: str
    published_at: datetime                # timezone-aware UTC
    summary: str = ""                     # plain-text teaser from the feed
    content: str = ""                     # fuller text when the feed or page provides it
    source_weight: int = 2
    strict_filter: bool = False
    kind: str = "news"                    # news | kev | nvd
    categories: list[str] = field(default_factory=list)
    relevance: float = 0.0
    score: float = 0.0
    cluster_id: int | None = None
    posted_feed: int = PENDING
    skip_reason: str = ""
    fetched_at: datetime = field(default_factory=utcnow)
    id: int | None = None
    url_hash: str = ""

    @property
    def text(self) -> str:
        """Best available body text."""
        return self.content if len(self.content) > len(self.summary) else self.summary

    @property
    def primary_category(self) -> str:
        return self.categories[0] if self.categories else "Security News"


@dataclass
class Story:
    """One digest entry: a cluster of articles about the same event."""

    primary: Article
    related: list[Article] = field(default_factory=list)
    score: float = 0.0
    summary: str = ""
    why_it_matters: str = ""
    market_impact: str = ""
    importance: int = 5
    llm_generated: bool = False
    tickers: list[str] = field(default_factory=list)

    @property
    def sources(self) -> list[str]:
        seen: list[str] = []
        for article in [self.primary, *self.related]:
            if article.source not in seen:
                seen.append(article.source)
        return seen


@dataclass
class ContinuingStory:
    """A story an earlier digest already covered that has new reporting today.
    It gets a mention in the opening summary instead of a full entry."""

    title: str            # headline of today's strongest new article
    url: str
    source: str
    teaser: str = ""      # lead sentences of that article, for the overview prompt
    new_reports: int = 1  # distinct outlets with new coverage


@dataclass
class Digest:
    date_label: str                       # e.g. "Thursday, December 3, 2026"
    date_key: str                         # e.g. "2026-12-03" (local date)
    overview: str
    stories: list[Story]
    articles_considered: int
    sources_considered: int
    model: str                            # model name, or "" when no LLM was used
    reading_minutes: float = 0.0
    window_hours: int = 24
    continuing: list[ContinuingStory] = field(default_factory=list)

    @property
    def featured_article_ids(self) -> list[int]:
        """Every stored article behind this digest's entries (used to avoid repeats)."""
        ids = [a.id for st in self.stories for a in [st.primary, *st.related] if a.id is not None]
        return ids + list(self.continuing_article_ids)

    continuing_article_ids: list[int] = field(default_factory=list)
