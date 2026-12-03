"""CISA Known Exploited Vulnerabilities catalogue (free public JSON, no key)."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone

from ..config import KevConfig
from ..db import Database
from ..http import HttpClient, HttpError
from ..models import Article, utcnow
from ..textutil import clean_ws, truncate, url_hash

log = logging.getLogger(__name__)

SOURCE_NAME = "CISA KEV"
_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve}"
_NEW_ENTRY_DAYS = 3


def parse_kev(body: bytes, now: datetime | None = None) -> list[Article]:
    """Turn catalogue entries added in the last few days into Articles."""
    now = now or utcnow()
    data = json.loads(body.decode("utf-8", errors="replace"))
    cutoff = (now - timedelta(days=_NEW_ENTRY_DAYS)).date()
    articles: list[Article] = []
    for item in data.get("vulnerabilities") or []:
        cve = clean_ws(str(item.get("cveID") or "")).upper()
        if not cve.startswith("CVE-"):
            continue
        try:
            added = datetime.strptime(str(item.get("dateAdded")), "%Y-%m-%d").date()
        except ValueError:
            continue
        if added < cutoff:
            continue

        vendor = clean_ws(str(item.get("vendorProject") or ""))
        product = clean_ws(str(item.get("product") or ""))
        name = clean_ws(str(item.get("vulnerabilityName") or ""))
        description = clean_ws(str(item.get("shortDescription") or ""))
        action = clean_ws(str(item.get("requiredAction") or ""))
        due = clean_ws(str(item.get("dueDate") or ""))
        ransomware = clean_ws(str(item.get("knownRansomwareCampaignUse") or "")).lower() == "known"

        title = f"CISA adds {cve} to Known Exploited Vulnerabilities: {name or (vendor + ' ' + product).strip()}"
        parts = [
            f"CISA added {cve} ({vendor} {product}) to its Known Exploited Vulnerabilities catalog on "
            f"{added.isoformat()}, meaning exploitation in the wild has been confirmed.",
            description,
        ]
        if ransomware:
            parts.append("CISA lists this vulnerability as known to be used in ransomware campaigns.")
        if action:
            parts.append(f"Required action: {action}")
        if due:
            parts.append(f"Federal agency remediation due date: {due}.")
        summary = " ".join(p for p in parts if p)

        # The catalogue only carries a date. Use "now" for entries added today so
        # they sort as fresh; midday UTC for the ones from previous days.
        published = now if added >= now.date() else datetime(
            added.year, added.month, added.day, 12, tzinfo=timezone.utc
        )
        url = _CATALOG_URL.format(cve=cve)
        articles.append(
            Article(
                url=url,
                url_hash=url_hash(url),
                title=truncate(title, 300),
                source=SOURCE_NAME,
                source_weight=3,
                kind="kev",
                published_at=published,
                summary=truncate(summary, 1500),
                fetched_at=now,
            )
        )
    return articles


async def fetch_kev(http: HttpClient, db: Database | None, cfg: KevConfig) -> list[Article]:
    """Fetch the catalogue. Returns [] on any failure (logged)."""
    state = db.feed_state(cfg.url) if db else None
    try:
        resp = await http.get(
            cfg.url,
            etag=state["etag"] if state else None,
            last_modified=state["last_modified"] if state else None,
            max_bytes=20_000_000,
        )
    except HttpError as exc:
        if db:
            db.feed_failed(cfg.url, str(exc))
        log.warning("CISA KEV fetch failed: %s", exc)
        return []
    if resp.not_modified:
        if db:
            db.feed_ok(cfg.url, None, None)
        return []
    try:
        articles = parse_kev(resp.body)
    except (ValueError, AttributeError, TypeError) as exc:
        if db:
            db.feed_failed(cfg.url, f"bad JSON: {exc}")
        log.warning("CISA KEV returned unreadable JSON: %s", exc)
        return []
    if db:
        db.feed_ok(cfg.url, resp.header("ETag") or None, resp.header("Last-Modified") or None)
    return articles
