"""NIST NVD CVE API 2.0 (free, keyless). Collects newly published critical CVEs.

Keyless access allows 5 requests per rolling 30 seconds. This module makes at
most two requests per poll, several seconds apart, and polls every couple of
hours, so it never gets near the limit and never runs out of quota.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone

from ..config import NvdConfig
from ..db import Database
from ..http import HttpClient, HttpError
from ..models import Article, utcnow
from ..textutil import clean_ws, truncate, url_hash

log = logging.getLogger(__name__)

SOURCE_NAME = "NIST NVD"
_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/{cve}"
_WINDOW_HOURS = 48
_PAUSE_BETWEEN_REQUESTS = 7.0


def _fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _best_score(metrics: dict) -> float:
    best = 0.0
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for metric in metrics.get(key) or []:
            try:
                best = max(best, float(metric["cvssData"]["baseScore"]))
            except (KeyError, TypeError, ValueError):
                continue
    return best


def parse_nvd(body: bytes, min_cvss: float, now: datetime | None = None) -> list[tuple[float, Article]]:
    """Parse an API response into (score, Article) pairs at or above min_cvss."""
    now = now or utcnow()
    data = json.loads(body.decode("utf-8", errors="replace"))
    out: list[tuple[float, Article]] = []
    for wrapper in data.get("vulnerabilities") or []:
        cve = wrapper.get("cve") or {}
        cve_id = clean_ws(str(cve.get("id") or "")).upper()
        if not cve_id.startswith("CVE-") or str(cve.get("vulnStatus", "")).lower() == "rejected":
            continue
        score = _best_score(cve.get("metrics") or {})
        if score < min_cvss:
            continue
        description = ""
        for desc in cve.get("descriptions") or []:
            if desc.get("lang") == "en":
                description = clean_ws(str(desc.get("value") or ""))
                break
        if not description:
            continue
        try:
            published = datetime.fromisoformat(str(cve.get("published")).replace("Z", "+00:00"))
            if published.tzinfo is None:
                published = published.replace(tzinfo=timezone.utc)
        except ValueError:
            published = now
        url = _DETAIL_URL.format(cve=cve_id)
        out.append(
            (
                score,
                Article(
                    url=url,
                    url_hash=url_hash(url),
                    title=truncate(f"{cve_id} (CVSS {score:.1f}): {description}", 240),
                    source=SOURCE_NAME,
                    source_weight=2,
                    kind="nvd",
                    published_at=min(published, now),
                    summary=truncate(f"{cve_id}, CVSS base score {score:.1f} (critical). {description}", 1500),
                    fetched_at=now,
                ),
            )
        )
    return out


async def fetch_nvd(http: HttpClient, db: Database | None, cfg: NvdConfig) -> list[Article]:
    """Newly published critical CVEs not yet stored, best first. [] on failure (logged)."""
    now = utcnow()
    base = {
        "pubStartDate": _fmt(now - timedelta(hours=_WINDOW_HOURS)),
        "pubEndDate": _fmt(now),
        "resultsPerPage": "200",
    }
    found: dict[str, tuple[float, Article]] = {}
    for i, severity_param in enumerate(("cvssV3Severity", "cvssV4Severity")):
        if i:
            await asyncio.sleep(_PAUSE_BETWEEN_REQUESTS)
        try:
            resp = await http.get(cfg.url, params={**base, severity_param: "CRITICAL"}, timeout=45)
            for score, article in parse_nvd(resp.body, cfg.min_cvss, now):
                found.setdefault(article.url_hash, (score, article))
        except HttpError as exc:
            if db:
                db.feed_failed(cfg.url, str(exc))
            log.warning("NVD request failed (%s): %s", severity_param, exc)
            if not found:
                return []
        except (ValueError, AttributeError, TypeError) as exc:
            log.warning("NVD returned unreadable JSON (%s): %s", severity_param, exc)
    if db:
        db.feed_ok(cfg.url, None, None)

    candidates = list(found.values())
    if db and candidates:
        known = db.known_hashes([a.url_hash for _, a in candidates])
        candidates = [(s, a) for s, a in candidates if a.url_hash not in known]
    # Highest score first, newest first. The pipeline decides which of these are
    # posted to the channel (watchlist filter + per-poll cap); the rest are kept
    # for de-duplication and the digest only.
    candidates.sort(key=lambda pair: (pair[0], pair[1].published_at), reverse=True)
    return [a for _, a in candidates]
