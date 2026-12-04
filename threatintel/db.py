"""SQLite storage. One small file, no server, nothing to administer."""

from __future__ import annotations

import logging
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .models import FILTERED, PENDING, POSTED, SKIPPED, Article, utcnow
from .textutil import url_hash

log = logging.getLogger(__name__)

_URL_LINE_RE = re.compile(r"^\*\*URL:\*\* (\S+)\s*$", re.MULTILINE)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS articles (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    url_hash      TEXT NOT NULL UNIQUE,
    url           TEXT NOT NULL,
    title         TEXT NOT NULL,
    source        TEXT NOT NULL,
    source_weight INTEGER NOT NULL DEFAULT 2,
    kind          TEXT NOT NULL DEFAULT 'news',
    published_at  TEXT NOT NULL,
    fetched_at    TEXT NOT NULL,
    summary       TEXT NOT NULL DEFAULT '',
    content       TEXT NOT NULL DEFAULT '',
    categories    TEXT NOT NULL DEFAULT '',
    relevance     REAL NOT NULL DEFAULT 0,
    score         REAL NOT NULL DEFAULT 0,
    cluster_id    INTEGER,
    posted_feed   INTEGER NOT NULL DEFAULT 0,
    skip_reason   TEXT NOT NULL DEFAULT '',
    posted_at     TEXT
);
CREATE INDEX IF NOT EXISTS idx_articles_published ON articles(published_at);
CREATE INDEX IF NOT EXISTS idx_articles_posted ON articles(posted_feed);
CREATE INDEX IF NOT EXISTS idx_articles_cluster ON articles(cluster_id);

CREATE TABLE IF NOT EXISTS feed_state (
    url           TEXT PRIMARY KEY,
    etag          TEXT,
    last_modified TEXT,
    last_ok       TEXT,
    last_checked  TEXT,
    fail_count    INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT
);

CREATE TABLE IF NOT EXISTS digests (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    date_key    TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    story_count INTEGER NOT NULL,
    model       TEXT NOT NULL DEFAULT '',
    body        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_digests_date ON digests(date_key);

CREATE TABLE IF NOT EXISTS digest_items (
    digest_id   INTEGER NOT NULL,
    article_id  INTEGER NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (digest_id, article_id)
);
CREATE INDEX IF NOT EXISTS idx_digest_items_created ON digest_items(created_at);

CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _row_to_article(row: sqlite3.Row) -> Article:
    return Article(
        id=row["id"],
        url_hash=row["url_hash"],
        url=row["url"],
        title=row["title"],
        source=row["source"],
        source_weight=row["source_weight"],
        kind=row["kind"],
        published_at=_parse(row["published_at"]),
        fetched_at=_parse(row["fetched_at"]),
        summary=row["summary"],
        content=row["content"],
        categories=[c for c in row["categories"].split("|") if c],
        relevance=row["relevance"],
        score=row["score"],
        cluster_id=row["cluster_id"],
        posted_feed=row["posted_feed"],
        skip_reason=row["skip_reason"],
    )


class Database:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path), timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        try:
            # Fold the write-ahead log back into the main file, so the .db file
            # alone is a complete copy (the GitHub Actions mode saves just that file).
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    # ---- articles ---------------------------------------------------------
    def is_empty(self) -> bool:
        return self.conn.execute("SELECT 1 FROM articles LIMIT 1").fetchone() is None

    def known_hashes(self, hashes: list[str]) -> set[str]:
        known: set[str] = set()
        for start in range(0, len(hashes), 500):
            chunk = hashes[start : start + 500]
            marks = ",".join("?" * len(chunk))
            rows = self.conn.execute(
                f"SELECT url_hash FROM articles WHERE url_hash IN ({marks})", chunk
            ).fetchall()
            known.update(r["url_hash"] for r in rows)
        return known

    def insert_article(self, a: Article) -> int | None:
        """Insert; returns the new row id, or None when the URL already exists."""
        try:
            cur = self.conn.execute(
                """INSERT INTO articles
                   (url_hash, url, title, source, source_weight, kind, published_at, fetched_at,
                    summary, content, categories, relevance, score, cluster_id, posted_feed, skip_reason)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    a.url_hash, a.url, a.title, a.source, a.source_weight, a.kind,
                    _iso(a.published_at), _iso(a.fetched_at), a.summary, a.content,
                    "|".join(a.categories), a.relevance, a.score, a.cluster_id,
                    a.posted_feed, a.skip_reason,
                ),
            )
        except sqlite3.IntegrityError:
            return None
        a.id = cur.lastrowid
        if a.cluster_id is None:
            a.cluster_id = a.id
            self.conn.execute("UPDATE articles SET cluster_id=? WHERE id=?", (a.id, a.id))
        self.conn.commit()
        return a.id

    def recent_articles(self, hours: float, include_filtered: bool = False) -> list[Article]:
        since = _iso(utcnow() - timedelta(hours=hours))
        sql = "SELECT * FROM articles WHERE published_at >= ?"
        if not include_filtered:
            sql += f" AND posted_feed != {FILTERED}"
        sql += " ORDER BY published_at ASC"
        return [_row_to_article(r) for r in self.conn.execute(sql, (since,)).fetchall()]

    def pending_posts(self, limit: int) -> list[Article]:
        rows = self.conn.execute(
            "SELECT * FROM articles WHERE posted_feed=? ORDER BY published_at ASC LIMIT ?",
            (PENDING, limit),
        ).fetchall()
        return [_row_to_article(r) for r in rows]

    def pending_count(self) -> int:
        return self.conn.execute(
            "SELECT COUNT(*) AS n FROM articles WHERE posted_feed=?", (PENDING,)
        ).fetchone()["n"]

    def mark_posted(self, article_id: int) -> None:
        self.conn.execute(
            "UPDATE articles SET posted_feed=?, posted_at=? WHERE id=?",
            (POSTED, _iso(utcnow()), article_id),
        )
        self.conn.commit()

    def mark_skipped(self, article_id: int, reason: str) -> None:
        self.conn.execute(
            "UPDATE articles SET posted_feed=?, skip_reason=? WHERE id=?",
            (SKIPPED, reason, article_id),
        )
        self.conn.commit()

    def expire_pending(self, max_age_hours: float) -> int:
        """Stop trying to post items that became stale while waiting in the queue."""
        cutoff = _iso(utcnow() - timedelta(hours=max_age_hours))
        cur = self.conn.execute(
            "UPDATE articles SET posted_feed=?, skip_reason='expired in queue' "
            "WHERE posted_feed=? AND published_at < ?",
            (SKIPPED, PENDING, cutoff),
        )
        self.conn.commit()
        return cur.rowcount

    def set_content(self, article_id: int, content: str) -> None:
        self.conn.execute("UPDATE articles SET content=? WHERE id=?", (content, article_id))
        self.conn.commit()

    def set_cluster(self, article_ids: list[int], cluster_id: int) -> None:
        self.conn.executemany(
            "UPDATE articles SET cluster_id=? WHERE id=?", [(cluster_id, i) for i in article_ids]
        )
        self.conn.commit()

    def prune(self, retention_days: int) -> int:
        cutoff = _iso(utcnow() - timedelta(days=retention_days))
        cur = self.conn.execute("DELETE FROM articles WHERE published_at < ? AND fetched_at < ?", (cutoff, cutoff))
        self.conn.execute("DELETE FROM digests WHERE created_at < ?", (cutoff,))
        self.conn.execute("DELETE FROM digest_items WHERE created_at < ?", (cutoff,))
        self.conn.commit()
        if cur.rowcount > 0:
            try:
                self.conn.execute("VACUUM")          # give the space back; keeps the file small
            except sqlite3.Error:
                pass
        return cur.rowcount

    def stats(self) -> dict[str, int]:
        since = _iso(utcnow() - timedelta(hours=24))
        row = self.conn.execute(
            """SELECT COUNT(*) AS total,
                      SUM(CASE WHEN fetched_at >= ? THEN 1 ELSE 0 END) AS last24,
                      SUM(CASE WHEN posted_feed=1 AND posted_at >= ? THEN 1 ELSE 0 END) AS posted24,
                      SUM(CASE WHEN posted_feed=0 THEN 1 ELSE 0 END) AS pending
               FROM articles""",
            (since, since),
        ).fetchone()
        return {k: int(row[k] or 0) for k in ("total", "last24", "posted24", "pending")}

    # ---- feed state -------------------------------------------------------
    def feed_state(self, url: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM feed_state WHERE url=?", (url,)).fetchone()

    def feed_ok(self, url: str, etag: str | None, last_modified: str | None) -> None:
        now = _iso(utcnow())
        self.conn.execute(
            """INSERT INTO feed_state (url, etag, last_modified, last_ok, last_checked, fail_count, last_error)
               VALUES (?,?,?,?,?,0,NULL)
               ON CONFLICT(url) DO UPDATE SET
                   etag=COALESCE(excluded.etag, feed_state.etag),
                   last_modified=COALESCE(excluded.last_modified, feed_state.last_modified),
                   last_ok=excluded.last_ok, last_checked=excluded.last_checked,
                   fail_count=0, last_error=NULL""",
            (url, etag, last_modified, now, now),
        )
        self.conn.commit()

    def feed_failed(self, url: str, error: str) -> int:
        now = _iso(utcnow())
        self.conn.execute(
            """INSERT INTO feed_state (url, last_checked, fail_count, last_error) VALUES (?,?,1,?)
               ON CONFLICT(url) DO UPDATE SET
                   last_checked=excluded.last_checked,
                   fail_count=feed_state.fail_count+1, last_error=excluded.last_error""",
            (url, now, error[:300]),
        )
        self.conn.commit()
        return self.conn.execute("SELECT fail_count FROM feed_state WHERE url=?", (url,)).fetchone()["fail_count"]

    def failing_feeds(self, min_failures: int = 3) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM feed_state WHERE fail_count >= ? ORDER BY fail_count DESC", (min_failures,)
        ).fetchall()

    # ---- digests ----------------------------------------------------------
    def digest_exists(self, date_key: str) -> bool:
        return (
            self.conn.execute("SELECT 1 FROM digests WHERE date_key=? LIMIT 1", (date_key,)).fetchone()
            is not None
        )

    def record_digest(self, date_key: str, story_count: int, model: str, body: str,
                      article_ids: list[int] | None = None) -> None:
        """Archive a posted digest and remember which articles it covered, so
        later digests do not present the same stories again."""
        now = _iso(utcnow())
        cur = self.conn.execute(
            "INSERT INTO digests (date_key, created_at, story_count, model, body) VALUES (?,?,?,?,?)",
            (date_key, now, story_count, model, body),
        )
        self.conn.executemany(
            "INSERT OR IGNORE INTO digest_items (digest_id, article_id, created_at) VALUES (?,?,?)",
            [(cur.lastrowid, article_id, now) for article_id in sorted(set(article_ids or []))],
        )
        self.conn.commit()

    def featured_articles(self, days: int = 7) -> list[Article]:
        """Articles that appeared in a digest posted in the last `days` days."""
        cutoff = _iso(utcnow() - timedelta(days=days))
        ids = {r["article_id"] for r in self.conn.execute(
            "SELECT article_id FROM digest_items WHERE created_at >= ?", (cutoff,))}

        # Digests posted before this record existed only have their text. Each
        # entry in it carries a "**URL:** ..." line, which identifies the article.
        legacy = self.conn.execute(
            "SELECT body FROM digests WHERE created_at >= ? "
            "AND id NOT IN (SELECT DISTINCT digest_id FROM digest_items)", (cutoff,)
        ).fetchall()
        hashes = [url_hash(u) for row in legacy for u in _URL_LINE_RE.findall(row["body"] or "")]
        for start in range(0, len(hashes), 500):
            chunk = hashes[start : start + 500]
            marks = ",".join("?" * len(chunk))
            ids.update(r["id"] for r in self.conn.execute(
                f"SELECT id FROM articles WHERE url_hash IN ({marks})", chunk))

        out: list[Article] = []
        id_list = sorted(ids)
        for start in range(0, len(id_list), 500):
            chunk = id_list[start : start + 500]
            marks = ",".join("?" * len(chunk))
            out.extend(_row_to_article(r) for r in self.conn.execute(
                f"SELECT * FROM articles WHERE id IN ({marks})", chunk))
        return out

    # ---- key/value --------------------------------------------------------
    def get(self, key: str, default: str = "") -> str:
        row = self.conn.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    def delete(self, key: str) -> None:
        self.conn.execute("DELETE FROM kv WHERE key=?", (key,))
        self.conn.commit()

    def set(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO kv (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )
        self.conn.commit()
