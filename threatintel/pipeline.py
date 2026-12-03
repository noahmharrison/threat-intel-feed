"""One collection cycle: fetch -> filter -> classify -> de-duplicate -> store.

The Discord layer only has to post whatever this leaves in the PENDING state.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .classify import CATEGORIES, classify_article, valid_categories
from .config import Settings
from .db import Database
from .dedupe import FEED_THRESHOLD, StoryIndex
from .http import HttpClient
from .llm import OllamaClient
from .market import WatchlistMatcher
from .models import FILTERED, PENDING, SKIPPED, Article, utcnow
from .ranking import score_article
from .sources import kev, nvd, rss
from .textutil import truncate

log = logging.getLogger(__name__)

_IGNORE_OLDER_THAN_DAYS = 7          # never store ancient feed entries
_INDEX_WINDOW_HOURS = 96
_MAX_LLM_CLASSIFICATIONS_PER_CYCLE = 15

_CLASSIFY_SYSTEM = (
    "You label news items for a cybersecurity news feed. Judge only from the text given. "
    "Reply with a single JSON object and nothing else."
)
_CLASSIFY_SCHEMA = {
    "type": "object",
    "properties": {
        "relevant": {"type": "boolean"},
        "categories": {"type": "array", "items": {"type": "string", "enum": CATEGORIES}},
    },
    "required": ["relevant", "categories"],
}


@dataclass
class CycleReport:
    feeds_ok: int = 0
    feeds_unchanged: int = 0
    feeds_failed: int = 0
    failed_names: list[str] = field(default_factory=list)
    new_articles: int = 0
    queued: int = 0
    duplicates: int = 0
    filtered: int = 0
    held_back: int = 0
    llm_checked: int = 0

    def summary(self) -> str:
        return (
            f"feeds ok={self.feeds_ok} unchanged={self.feeds_unchanged} failed={self.feeds_failed} | "
            f"new={self.new_articles} queued={self.queued} same-story={self.duplicates} "
            f"filtered={self.filtered} held-back={self.held_back} llm-checked={self.llm_checked}"
        )


class Pipeline:
    def __init__(self, settings: Settings, db: Database, http: HttpClient, llm: OllamaClient):
        self.settings = settings
        self.db = db
        self.http = http
        self.llm = llm
        self.matcher = WatchlistMatcher(settings.watchlist)

    # ------------------------------------------------------------------ #
    def _due(self, key: str, minutes: int) -> bool:
        last = self.db.get(key)
        if not last:
            return True
        try:
            return utcnow() - datetime.fromisoformat(last) >= timedelta(minutes=minutes)
        except ValueError:
            return True

    async def _gather_candidates(self, report: CycleReport) -> list[Article]:
        s = self.settings
        candidates: list[Article] = []

        results = await rss.fetch_all(self.http, self.db, s.active_feeds)
        failures = [r for r in results if r.status == "error"]
        for result in results:
            if result.status == "ok":
                report.feeds_ok += 1
                candidates.extend(result.articles)
            elif result.status == "unchanged":
                report.feeds_unchanged += 1
            else:
                report.feeds_failed += 1
                report.failed_names.append(result.source.name)

        if failures and len(failures) == len(results) and len(results) > 3:
            # Almost certainly the connection, not the publishers: say so once.
            log.warning("All %d feeds failed this cycle (for example: %s). Is the internet connection down?",
                        len(failures), truncate(failures[0].error, 140))
        else:
            for result in failures:
                # Speak up on the 1st and 3rd consecutive failure, then only now and again.
                loud = result.fail_count in (1, 3) or result.fail_count % 20 == 0
                log.log(logging.WARNING if loud else logging.DEBUG, "Feed failed (%s, %d in a row): %s",
                        truncate(result.error, 140), result.fail_count, result.source.name)

        if s.kev.enabled and self._due("kev_last_poll", s.kev.poll_minutes):
            candidates.extend(await kev.fetch_kev(self.http, self.db, s.kev))
            self.db.set("kev_last_poll", utcnow().isoformat())

        if s.nvd.enabled and self._due("nvd_last_poll", s.nvd.poll_minutes):
            candidates.extend(await nvd.fetch_nvd(self.http, self.db, s.nvd))
            self.db.set("nvd_last_poll", utcnow().isoformat())

        return candidates

    async def _refine_with_llm(self, article: Article) -> bool:
        """Second opinion on relevance/category. Returns False when the LLM says off-topic."""
        user = (
            f"Title: {article.title}\n"
            f"Source: {article.source}\n"
            f"Excerpt: {truncate(article.text, 900)}\n\n"
            "1. Is this item relevant to cybersecurity professionals (threats, vulnerabilities, "
            "breaches, the security industry, security policy or security technology)?\n"
            f"2. Pick the one or two best categories from this list: {', '.join(CATEGORIES)}.\n\n"
            'Answer as JSON: {"relevant": true or false, "categories": ["..."]}'
        )
        answer = await self.llm.chat_json(_CLASSIFY_SYSTEM, user, schema=_CLASSIFY_SCHEMA,
                                          temperature=0.0, max_tokens=80)
        if not answer:
            return True
        categories = valid_categories(answer.get("categories") or [])
        if categories:
            article.categories = categories
        return bool(answer.get("relevant", True))

    # ------------------------------------------------------------------ #
    async def collect(self) -> CycleReport:
        """Run one cycle. Never raises for ordinary network or parsing problems."""
        s = self.settings
        report = CycleReport()
        first_run = self.db.is_empty()
        now = utcnow()

        candidates = await self._gather_candidates(report)

        # Drop what we already have, repeats inside this batch, and ancient items.
        known = self.db.known_hashes([a.url_hash for a in candidates])
        fresh: dict[str, Article] = {}
        ancient_cutoff = now - timedelta(days=_IGNORE_OLDER_THAN_DAYS)
        for article in candidates:
            if article.url_hash in known or article.url_hash in fresh:
                continue
            if article.published_at < ancient_cutoff:
                continue
            fresh[article.url_hash] = article
        new_articles = sorted(fresh.values(), key=lambda a: a.published_at)
        if not new_articles:
            return report

        index = StoryIndex(self.db.recent_articles(_INDEX_WINDOW_HOURS))
        feed_cutoff = now - timedelta(hours=s.feed_max_age_hours)
        first_run_cutoff = now - timedelta(hours=s.first_run_post_hours)
        llm_budget = _MAX_LLM_CLASSIFICATIONS_PER_CYCLE if s.llm_classify != "off" else 0
        nvd_posts = 0

        for article in new_articles:
            result = classify_article(article)
            text_for_match = f"{article.title}. {article.text[:3000]}"
            watchlisted = self.matcher.mentions_any(text_for_match)
            article.score = score_article(article, watchlisted, now)
            article.posted_feed = PENDING

            if result.excluded:
                article.posted_feed, article.skip_reason = FILTERED, result.reason

            # Same story already seen from another outlet?
            if article.posted_feed != FILTERED:
                match, similarity = index.best_match(article)
                if match is not None and similarity >= FEED_THRESHOLD:
                    article.cluster_id = match.cluster_id or match.id
                    if s.suppress_near_duplicates and article.kind == "news":
                        article.posted_feed = SKIPPED
                        article.skip_reason = f"same story as {match.source} ({similarity:.2f})"
                        report.duplicates += 1

            # Age and volume rules.
            if article.posted_feed == PENDING:
                if article.published_at < feed_cutoff:
                    article.posted_feed, article.skip_reason = SKIPPED, f"older than {s.feed_max_age_hours}h"
                elif first_run and article.published_at < first_run_cutoff:
                    article.posted_feed, article.skip_reason = SKIPPED, "first-run backlog"
                elif article.kind == "nvd":
                    if not s.nvd.post_to_feed:
                        article.posted_feed, article.skip_reason = SKIPPED, "nvd: digest only"
                    elif s.nvd.watchlist_only and not watchlisted:
                        article.posted_feed, article.skip_reason = SKIPPED, "nvd: vendor not on watchlist"
                    elif nvd_posts >= s.nvd.max_per_poll:
                        article.posted_feed, article.skip_reason = SKIPPED, "nvd: per-poll cap"
                    else:
                        nvd_posts += 1
                if article.posted_feed == SKIPPED and not article.skip_reason.startswith("same story"):
                    report.held_back += 1

            # LLM second opinion, only for items about to be posted.
            if (
                article.posted_feed == PENDING
                and article.kind == "news"
                and llm_budget > 0
                and (s.llm_classify == "all" or not result.confident)
                and await self.llm.available()
            ):
                llm_budget -= 1
                report.llm_checked += 1
                relevant = await self._refine_with_llm(article)
                if not relevant and result.relevance < 0.5:
                    article.posted_feed, article.skip_reason = FILTERED, "LLM: not security-relevant"

            if article.posted_feed == FILTERED:
                report.filtered += 1

            if self.db.insert_article(article) is None:
                continue                      # raced with an identical URL
            report.new_articles += 1
            if article.posted_feed == PENDING:
                report.queued += 1
            if article.posted_feed != FILTERED:
                index.add(article)

        return report

    def housekeeping(self) -> None:
        expired = self.db.expire_pending(self.settings.feed_max_age_hours)
        if expired:
            log.info("Dropped %d queued items that became stale before posting", expired)
        pruned = self.db.prune(self.settings.retention_days)
        if pruned:
            log.info("Pruned %d articles older than %d days", pruned, self.settings.retention_days)
