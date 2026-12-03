"""Small text helpers: HTML to text, URL normalisation, sentences, CVE IDs."""

from __future__ import annotations

import hashlib
import html
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from bs4 import BeautifulSoup

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_WS_RE = re.compile(r"\s+")
_TRACKING_PREFIXES = ("utm_",)
_TRACKING_PARAMS = {
    "fbclid", "gclid", "mc_cid", "mc_eid", "ref", "ref_src", "source", "cmpid",
    "ftag", "ncid", "sh", "taid", "_hsenc", "_hsmi", "mkt_tok", "icid", "spm",
}
_SENTENCE_RE = re.compile(r"(?<=[.!?])[\"')\]]*\s+(?=[\"'(\[]?[A-Z0-9])")
_ABBREVIATIONS = ("e.g.", "i.e.", "vs.", "Inc.", "Corp.", "Ltd.", "Co.", "U.S.", "U.K.", "Mr.", "Ms.", "Dr.", "No.")


def clean_ws(text: str) -> str:
    return _WS_RE.sub(" ", text or "").strip()


def strip_html(markup: str) -> str:
    """Convert an HTML fragment to readable plain text."""
    if not markup:
        return ""
    if "<" not in markup and "&" not in markup:
        return clean_ws(markup)
    soup = BeautifulSoup(markup, "html.parser")
    for tag in soup(["script", "style", "noscript", "iframe", "svg", "form"]):
        tag.decompose()
    return clean_ws(html.unescape(soup.get_text(" ")))


def canonical_url(url: str) -> str:
    """Normalise a URL so the same article is recognised across feeds."""
    url = (url or "").strip()
    if not url:
        return ""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    scheme = (parts.scheme or "https").lower()
    host = parts.netloc.lower()
    if host.startswith("www."):
        host = host[4:]
    query = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k.lower() not in _TRACKING_PARAMS and not k.lower().startswith(_TRACKING_PREFIXES)
    ]
    path = parts.path.rstrip("/") or "/"
    return urlunsplit((scheme, host, path, urlencode(query), ""))


def url_hash(url: str) -> str:
    return hashlib.sha1(canonical_url(url).encode("utf-8", "replace")).hexdigest()


def extract_cves(text: str) -> set[str]:
    return {m.upper() for m in CVE_RE.findall(text or "")}


def split_sentences(text: str) -> list[str]:
    """Good-enough sentence splitter for news prose."""
    text = clean_ws(text)
    if not text:
        return []
    protected = text
    for abbr in _ABBREVIATIONS:
        protected = protected.replace(abbr, abbr.replace(".", "․"))
    parts = _SENTENCE_RE.split(protected)
    return [p.replace("․", ".").strip() for p in parts if p.strip()]


def truncate(text: str, limit: int, suffix: str = "...") -> str:
    """Cut text to at most `limit` characters, preferring a word boundary."""
    text = text or ""
    if len(text) <= limit:
        return text
    cut = text[: max(0, limit - len(suffix))]
    space = cut.rfind(" ")
    if space > limit * 0.6:
        cut = cut[:space]
    return cut.rstrip(" ,;:-") + suffix


def first_sentences(text: str, count: int, max_chars: int = 700) -> str:
    """Leading sentences of a text, for extractive fallbacks."""
    picked: list[str] = []
    total = 0
    for sentence in split_sentences(text):
        if len(sentence) < 25:          # bylines, image captions, "Read more"
            continue
        if total + len(sentence) > max_chars and picked:
            break
        picked.append(sentence)
        total += len(sentence) + 1
        if len(picked) >= count:
            break
    return truncate(" ".join(picked), max_chars)


def word_count(text: str) -> int:
    return len((text or "").split())
