"""Same-story detection.

Exact duplicates are caught earlier by the URL hash. This module finds
*different* articles about the *same* event (several outlets covering one
breach) with TF-IDF cosine similarity over the headline and lead text, plus a
shared-CVE rule. No model or external service is needed.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field

from .models import Article
from .textutil import extract_cves

# Thresholds were tuned on representative same-story / different-story headline
# pairs (tests/test_core.py keeps them honest). Raising a threshold means fewer
# false merges and more missed ones.
FEED_THRESHOLD = 0.52      # confident enough to suppress a post in #news-feed
DIGEST_THRESHOLD = 0.38    # group in the digest
BORDERLINE_LOW = 0.27      # between this and DIGEST_THRESHOLD: ask the LLM
_CVE_ASSIST_THRESHOLD = 0.22

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9\-\.]*[a-z0-9]|[a-z0-9]")
_STOPWORDS = frozenset(
    """a an and are as at be been but by can could did do does for from had has have how if in into is it
    its may more most new no not of on or over says said say than that the their them then there these they
    this to under up was were what when which who why will with within without you your after before about
    against all also amid among any being between both during each just like many much now off only other
    our out own same so some such through too until very via while would report reports reported according
    week weekly today yesterday latest update updates news here get gets got make makes made use uses used
    using one two three first us we he she his her""".split()
)
_SUFFIXES = ("ations", "ation", "ities", "ments", "ment", "ings", "ing", "ies", "ied", "ers", "er", "ed", "es", "s")
_TITLE_REPEAT = 3
_LEAD_WORDS = 60


def _stem(token: str) -> str:
    if len(token) <= 4 or token.startswith("cve-") or any(ch.isdigit() for ch in token):
        return token
    for suffix in _SUFFIXES:
        if token.endswith(suffix) and len(token) - len(suffix) >= 4:
            stem = token[: -len(suffix)]
            if suffix in ("ies", "ied", "ities"):
                stem += "y" if suffix != "ities" else "ity"
            return stem
    return token


def tokenize(text: str) -> list[str]:
    out: list[str] = []
    for raw in _TOKEN_RE.findall((text or "").lower()):
        token = raw.strip(".-")
        if len(token) < 2 or token in _STOPWORDS:
            continue
        out.append(_stem(token))
    return out


@dataclass
class _Doc:
    article: Article
    counts: Counter
    title_cves: set[str]
    all_cves: set[str]
    # cached TF-IDF weights: (index epoch, weights, vector norm)
    cache: tuple[int, dict[str, float], float] | None = field(default=None, repr=False)


def _make_doc(article: Article) -> _Doc:
    counts: Counter = Counter()
    for token in tokenize(article.title):
        counts[token] += _TITLE_REPEAT
    lead = " ".join((article.summary or article.content or "").split()[:_LEAD_WORDS])
    counts.update(tokenize(lead))
    title_cves = extract_cves(article.title)
    return _Doc(article, counts, title_cves, title_cves | extract_cves(article.summary[:1200]))


class StoryIndex:
    """Incrementally built index of recent articles for same-story lookups."""

    def __init__(self, articles: list[Article] | None = None):
        self._docs: list[_Doc] = []
        self._df: Counter = Counter()
        # IDF values drift as documents are added. Cached vectors are reused
        # until the index has grown by a fifth, then recomputed (new "epoch").
        self._epoch = 0
        self._epoch_size = 0
        for article in articles or []:
            self.add(article)

    def __len__(self) -> int:
        return len(self._docs)

    def add(self, article: Article) -> None:
        doc = _make_doc(article)
        self._docs.append(doc)
        self._df.update(doc.counts.keys())
        if len(self._docs) > self._epoch_size * 1.2 + 5:
            self._epoch += 1
            self._epoch_size = len(self._docs)

    def _idf(self, token: str) -> float:
        return math.log((len(self._docs) + 1) / (self._df.get(token, 0) + 1)) + 1.0

    def _weights(self, doc: _Doc) -> tuple[dict[str, float], float]:
        if doc.cache is not None and doc.cache[0] == self._epoch:
            return doc.cache[1], doc.cache[2]
        weights = {t: (1.0 + math.log(c)) * self._idf(t) for t, c in doc.counts.items()}
        norm = math.sqrt(sum(w * w for w in weights.values()))
        doc.cache = (self._epoch, weights, norm)
        return weights, norm

    def _cosine(self, a: _Doc, b: _Doc) -> float:
        if not a.counts or not b.counts:
            return 0.0
        (wa, na), (wb, nb) = self._weights(a), self._weights(b)
        if not na or not nb:
            return 0.0
        if len(wa) > len(wb):
            wa, wb = wb, wa
        dot = sum(w * wb[t] for t, w in wa.items() if t in wb)
        return dot / (na * nb) if dot > 0 else 0.0

    def _pair_score(self, a: _Doc, b: _Doc) -> float:
        cosine = self._cosine(a, b)
        # The same CVE in both headlines is, on its own, strong evidence.
        if a.title_cves and a.title_cves & b.title_cves:
            return max(cosine, 0.9)
        # A CVE shared in the body only counts when the text is also similar and
        # neither side is a round-up listing many CVEs (Patch Tuesday articles).
        shared = a.all_cves & b.all_cves
        if shared and len(a.all_cves) <= 4 and len(b.all_cves) <= 4 and cosine >= _CVE_ASSIST_THRESHOLD:
            return max(cosine, FEED_THRESHOLD)
        return cosine

    def similarity(self, a: Article, b: Article) -> float:
        return self._pair_score(_make_doc(a), _make_doc(b))

    def best_match(self, article: Article, max_age_hours: float = 72.0) -> tuple[Article | None, float]:
        """Most similar already-indexed article (other than itself)."""
        doc = _make_doc(article)
        best: Article | None = None
        best_score = 0.0
        for other in self._docs:
            if other.article is article or (article.id and other.article.id == article.id):
                continue
            gap = abs((article.published_at - other.article.published_at).total_seconds()) / 3600.0
            if gap > max_age_hours:
                continue
            score = self._pair_score(doc, other)
            if score > best_score:
                best, best_score = other.article, score
        return best, best_score

    def pairs(self, minimum: float, only_ids: set[int] | None = None) -> list[tuple[float, Article, Article]]:
        """Article pairs scoring at least `minimum`, best first. With `only_ids`,
        both articles must be in that set (the index can hold a longer history
        than the window being clustered, which keeps word-rarity weights stable)."""
        docs = [d for d in self._docs if only_ids is None or d.article.id in only_ids]
        out: list[tuple[float, Article, Article]] = []
        for i, a in enumerate(docs):
            for b in docs[i + 1 :]:
                score = self._pair_score(a, b)
                if score >= minimum:
                    out.append((score, a.article, b.article))
        out.sort(key=lambda item: item[0], reverse=True)
        return out

    def shared_rare_title_tokens(self, a: Article, b: Article) -> int:
        """How many unusual words (names of groups, products, malware) two
        headlines share. Used as a tie-breaker when no LLM is available."""
        limit = max(2, int(0.01 * len(self._docs)))
        shared = set(tokenize(a.title)) & set(tokenize(b.title))
        return sum(1 for token in shared if self._df.get(token, 0) <= limit)


class UnionFind:
    def __init__(self) -> None:
        self._parent: dict[int, int] = {}

    def find(self, x: int) -> int:
        self._parent.setdefault(x, x)
        while self._parent[x] != x:
            self._parent[x] = self._parent[self._parent[x]]
            x = self._parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self._parent[max(ra, rb)] = min(ra, rb)
