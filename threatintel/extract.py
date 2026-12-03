"""Fetch an article page and pull out the main text, so digest summaries are
based on the real article rather than a two-line RSS teaser."""

from __future__ import annotations

import asyncio
import logging

from bs4 import BeautifulSoup

from .http import HttpClient, HttpError
from .textutil import clean_ws, truncate

log = logging.getLogger(__name__)

_MAX_CHARS = 12000
_MIN_USEFUL_CHARS = 400
_NOISE_TAGS = ["script", "style", "noscript", "nav", "header", "footer", "aside", "form",
               "figure", "figcaption", "iframe", "svg", "button", "template"]
_BLOCK_MARKERS = ("enable javascript", "verify you are human", "access denied", "are you a robot",
                  "checking your browser", "subscribe to continue", "captcha")


def extract_main_text(html_text: str) -> str:
    """Heuristic article extraction: the container holding the most paragraph text."""
    soup = BeautifulSoup(html_text, "html.parser")
    for tag in soup(_NOISE_TAGS):
        tag.decompose()

    def paragraphs(node) -> list[str]:
        out = []
        for p in node.find_all(["p", "li", "h2", "h3"]):
            text = clean_ws(p.get_text(" "))
            if len(text) >= 40 or (p.name in ("h2", "h3") and len(text) >= 8):
                out.append(text)
        return out

    candidates = soup.find_all("article") or []
    main = soup.find("main")
    if main is not None:
        candidates.append(main)
    best: list[str] = []
    for node in candidates:
        paras = paragraphs(node)
        if sum(map(len, paras)) > sum(map(len, best)):
            best = paras
    if sum(map(len, best)) < _MIN_USEFUL_CHARS and soup.body is not None:
        best = paragraphs(soup.body)

    # Drop exact repeats (teasers, pull quotes).
    seen: set[str] = set()
    unique = [p for p in best if not (p in seen or seen.add(p))]
    text = " ".join(unique)
    if len(text) < _MIN_USEFUL_CHARS:
        return ""
    lowered = text[:600].lower()
    if any(marker in lowered for marker in _BLOCK_MARKERS):
        return ""
    return truncate(text, _MAX_CHARS)


async def fetch_article_text(http: HttpClient, url: str) -> str:
    """Full article text, or '' when the page is blocked, paywalled or unreadable."""
    try:
        resp = await http.get(url, headers={"Accept": "text/html,application/xhtml+xml"},
                              max_bytes=4_000_000, timeout=20)
    except HttpError as exc:
        log.debug("Could not fetch article page (%s): %s", exc, url)
        return ""
    content_type = resp.header("Content-Type").lower()
    if content_type and "html" not in content_type:
        return ""
    try:
        return await asyncio.to_thread(extract_main_text, resp.text())
    except Exception as exc:  # malformed markup should never break the digest
        log.debug("Could not parse article page (%s): %s", exc, url)
        return ""
