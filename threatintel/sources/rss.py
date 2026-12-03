"""RSS/Atom collector."""

from __future__ import annotations

import asyncio
import calendar
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import feedparser

from ..config import FeedSource
from ..db import Database
from ..http import HttpClient, HttpError
from ..models import Article, utcnow
from ..textutil import clean_ws, strip_html, truncate, url_hash

log = logging.getLogger(__name__)

_MAX_ENTRIES_PER_FEED = 60
_MAX_SUMMARY_CHARS = 1500
_MAX_CONTENT_CHARS = 20000


@dataclass
class FeedResult:
    source: FeedSource
    status: str                       # ok | unchanged | error
    articles: list[Article] = field(default_factory=list)
    error: str = ""
    entries_seen: int = 0
    fail_count: int = 0               # consecutive failures, when status == "error"


def _entry_time(entry) -> datetime | None:
    for key in ("published_parsed", "updated_parsed", "created_parsed"):
        parsed = entry.get(key)
        if parsed:
            try:
                return datetime.fromtimestamp(calendar.timegm(parsed), tz=timezone.utc)
            except (OverflowError, ValueError, TypeError):
                continue
    return None


def parse_feed(body: bytes, source: FeedSource, content_type: str = "") -> tuple[list[Article], int]:
    """Parse feed bytes into Articles. Raises ValueError when it is not a feed."""
    headers = {"content-type": content_type} if content_type else {}
    parsed = feedparser.parse(body, response_headers=headers)
    entries = parsed.get("entries") or []
    if not entries:
        if parsed.get("bozo"):
            raise ValueError(f"not a valid RSS/Atom feed ({type(parsed.get('bozo_exception')).__name__})")
        return [], 0

    now = utcnow()
    articles: list[Article] = []
    for entry in entries[:_MAX_ENTRIES_PER_FEED]:
        link = clean_ws(entry.get("link") or "")
        title = strip_html(entry.get("title") or "")
        if not link.startswith(("http://", "https://")) or not title:
            continue

        published = _entry_time(entry) or now
        if published > now + timedelta(minutes=10):     # bad time zone in the feed
            published = now

        summary = strip_html(entry.get("summary") or entry.get("description") or "")
        content = ""
        for block in entry.get("content") or []:
            value = block.get("value") if isinstance(block, dict) else getattr(block, "value", "")
            text = strip_html(value or "")
            if len(text) > len(content):
                content = text
        if content and not summary:
            summary = content

        articles.append(
            Article(
                url=link,
                url_hash=url_hash(link),
                title=truncate(title, 300),
                source=source.name,
                source_weight=source.weight,
                strict_filter=source.strict,
                published_at=published,
                summary=truncate(summary, _MAX_SUMMARY_CHARS),
                content=truncate(content, _MAX_CONTENT_CHARS) if len(content) > len(summary) else "",
                fetched_at=now,
            )
        )
    return articles, len(entries)


async def fetch_feed(http: HttpClient, db: Database | None, source: FeedSource) -> FeedResult:
    """Fetch one feed. Never raises: failures come back as status='error' (the caller logs them)."""
    state = db.feed_state(source.url) if db else None
    try:
        resp = await http.get(
            source.url,
            etag=state["etag"] if state else None,
            last_modified=state["last_modified"] if state else None,
        )
    except HttpError as exc:
        fails = db.feed_failed(source.url, str(exc)) if db else 1
        return FeedResult(source, "error", error=str(exc), fail_count=fails)

    if resp.not_modified:
        if db:
            db.feed_ok(source.url, None, None)
        return FeedResult(source, "unchanged")

    try:
        articles, seen = await asyncio.to_thread(
            parse_feed, resp.body, source, resp.header("Content-Type")
        )
    except Exception as exc:  # feedparser can raise on truly broken input
        message = str(exc) or type(exc).__name__
        fails = db.feed_failed(source.url, message) if db else 1
        return FeedResult(source, "error", error=message, fail_count=fails)

    if db:
        db.feed_ok(source.url, resp.header("ETag") or None, resp.header("Last-Modified") or None)
    return FeedResult(source, "ok", articles=articles, entries_seen=seen)


async def fetch_all(http: HttpClient, db: Database | None, sources: list[FeedSource]) -> list[FeedResult]:
    """Fetch every feed concurrently (the HTTP client bounds the concurrency)."""
    results = await asyncio.gather(*(fetch_feed(http, db, s) for s in sources), return_exceptions=True)
    out: list[FeedResult] = []
    for source, result in zip(sources, results):
        if isinstance(result, BaseException):
            log.error("Unexpected error fetching %s: %r", source.name, result)
            out.append(FeedResult(source, "error", error=repr(result)))
        else:
            out.append(result)
    return out
