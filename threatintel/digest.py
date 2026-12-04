"""Daily digest builder.

Grounding rules (the "current news" requirement):
  * Only articles collected from live sources inside the look-back window are
    considered. Nothing comes from the model's memory.
  * Headline, source and URL are copied from the collected article. The model
    is never asked to produce them.
  * The model sees the article text and is told to use nothing else. Its answer
    is then checked: any CVE ID, large number or ticker symbol that does not
    appear in the source text causes a retry, and then a fall back to sentences
    extracted verbatim from the article.
  * With no model available the digest is still produced, extractively.

No repeats: every article behind a posted digest is recorded. For the next
seven days a story built on those articles is not given an entry again. If it
has new reporting, it is named in the opening summary as still developing.
"""

from __future__ import annotations

import logging
import math
import re
from collections import Counter, defaultdict
from datetime import datetime

from .config import Settings
from .db import Database
from .dedupe import BORDERLINE_LOW, DIGEST_THRESHOLD, StoryIndex, UnionFind
from .extract import fetch_article_text
from .http import HttpClient
from .llm import OllamaClient
from .market import WatchlistMatcher
from .models import Article, ContinuingStory, Digest, Story, utcnow
from .ranking import score_article, story_score
from .textutil import clean_ws, extract_cves, first_sentences, split_sentences, truncate, word_count

log = logging.getLogger(__name__)

_WORDS_PER_MINUTE = 220
_MAX_READING_MINUTES = 5.0
_MIN_STORIES = 3
_EXTRA_CANDIDATES = 3              # summarise a few extra, then let the LLM rating reorder
_MAX_LLM_PAIR_CHECKS = 8
_MIN_TEXT_FOR_LLM = 160            # shorter than this and there is nothing to summarise
_NO_REPEAT_DAYS = 7                # a story covered in a digest is not presented again for this long
_MAX_CONTINUING = 4                # most "still developing" stories mentioned in the opening
_OVERVIEW_MAX_SENTENCES = 8
_OVERVIEW_MAX_CHARS = 1800

_SUMMARY_SYSTEM = (
    "You are a cyber threat intelligence analyst writing one entry of a daily briefing for security "
    "professionals. Use ONLY facts stated in the article text you are given. Never add names, numbers, "
    "dates, CVE IDs, attributions or details that are not in that text, and never use prior knowledge "
    "about the topic. If the text is thin, write less. Write plain, precise prose with no hype. "
    "Reply with a single JSON object and nothing else."
)
_SUMMARY_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "why_it_matters": {"type": "string"},
        "market_impact": {"type": "string"},
        "importance": {"type": "integer"},
    },
    "required": ["summary", "why_it_matters", "market_impact", "importance"],
}
_OVERVIEW_SYSTEM = (
    "You write the opening lines of a daily cyber threat intelligence briefing. Use ONLY the story "
    "summaries provided. Do not add facts. Reply with a single JSON object and nothing else."
)
_OVERVIEW_SCHEMA = {"type": "object", "properties": {"overview": {"type": "string"}}, "required": ["overview"]}
_SAME_EVENT_SYSTEM = (
    "You compare two news headlines. Decide whether they report the same specific event or disclosure "
    "(not merely the same topic, company or product). Reply with a single JSON object and nothing else."
)
_SAME_EVENT_SCHEMA = {"type": "object", "properties": {"same_event": {"type": "boolean"}}, "required": ["same_event"]}

_NONE_ANSWERS = re.compile(
    r"^\W*(none|n/?a|not applicable|no (direct|clear|immediate|significant|notable|specific|obvious)?\s*"
    r"(market|investment|financial)?\s*(impact|implication)s?|nothing)\b",
    re.IGNORECASE,
)
_NUMBER_RE = re.compile(r"\d[\d,]*(?:\.\d+)?")
_TICKER_RES = (
    re.compile(r"\b(?:NASDAQ|NYSE|Nasdaq):\s?([A-Z]{1,5})\b"),
    re.compile(r"\$([A-Z]{1,5})\b"),
)
_BARE_PAREN_RE = re.compile(r"\(([A-Z]{1,5})\)")
_FALLBACK_WHY = {
    "Vulnerability": "Check whether the affected product is in your environment and review the vendor's fix or mitigation guidance.",
    "Breach": "Review any exposure through the affected organisation and watch for follow-on phishing that reuses the stolen data.",
    "Threat Actor": "Compare the reported tactics and indicators against your own detections and logs.",
    "Malware": "Confirm your endpoint and network detections cover the reported malware and its delivery method.",
    "Security Research": "New techniques tend to be adopted by attackers; consider whether your controls would catch this one.",
    "Industry News": "Vendor and market changes can affect product roadmaps, support and pricing for tools you rely on.",
    "Market Impact": "Financial and regulatory consequences shape security budgets and vendor risk decisions.",
    "AI": "AI systems are both a growing attack surface and an attacker tool; review how this applies to your deployments.",
    "Technology": "Assess whether this changes your security architecture or tooling plans.",
    "Policy & Law": "Legal and regulatory developments can change compliance obligations and reporting duties.",
}


# --------------------------------------------------------------------------- #
# grounding checks
# --------------------------------------------------------------------------- #
def _numbers(text: str, minimum_digits: int = 3) -> set[str]:
    found = set()
    for raw in _NUMBER_RE.findall(text or ""):
        normalised = raw.replace(",", "").rstrip(".")
        if "." in normalised:
            normalised = normalised.rstrip("0").rstrip(".")
        digits = sum(ch.isdigit() for ch in normalised)
        if digits >= minimum_digits:
            found.add(normalised)
    return found


def grounding_problems(
    output: str,
    source: str,
    allowed_tickers: set[str] | None = None,
    known_tickers: set[str] | None = None,
) -> list[str]:
    """Details in `output` that cannot be found in `source`. Empty list = grounded."""
    problems: list[str] = []

    invented_cves = extract_cves(output) - extract_cves(source)
    if invented_cves:
        problems.append("CVE IDs not in the article: " + ", ".join(sorted(invented_cves)))

    source_numbers = _numbers(source, minimum_digits=1)
    output_without_cves = re.sub(r"CVE-\d{4}-\d{4,7}", " ", output or "", flags=re.IGNORECASE)
    invented_numbers = {
        n for n in _numbers(output_without_cves)
        if n not in source_numbers and not re.fullmatch(r"20[0-3]\d", n)
    }
    if invented_numbers:
        problems.append("numbers not in the article: " + ", ".join(sorted(invented_numbers)))

    allowed = {t.upper() for t in (allowed_tickers or set())}
    known = {t.upper() for t in (known_tickers or set())}
    invented_tickers: set[str] = set()
    for pattern in _TICKER_RES:
        for ticker in pattern.findall(output or ""):
            if ticker not in allowed and not re.search(rf"\b{re.escape(ticker)}\b", source or ""):
                invented_tickers.add(ticker)
    # "(RCE)" or "(MFA)" in brackets are ordinary acronyms; a bare bracketed token
    # only counts as a ticker when it is a symbol from the watchlist.
    for token in _BARE_PAREN_RE.findall(output or ""):
        if token in known and token not in allowed and not re.search(rf"\b{re.escape(token)}\b", source or ""):
            invented_tickers.add(token)
    if invented_tickers:
        problems.append("ticker symbols not supported by the article: " + ", ".join(sorted(invented_tickers)))
    return problems


def _clean_field(value, limit: int) -> str:
    text = clean_ws(str(value or ""))
    text = re.sub(r"^(summary|why it matters|market impact)\s*:\s*", "", text, flags=re.IGNORECASE)
    return truncate(text, limit)


def digest_is_due(settings: Settings, db: Database, now: datetime | None = None) -> bool:
    """True once the local clock has passed DIGEST_TIME and today's digest has
    not been posted yet. Checked every cycle, so a machine (or a scheduled CI
    run) that was not running at the exact minute still delivers the digest."""
    local = (now or utcnow()).astimezone(settings.timezone)
    scheduled = local.replace(hour=settings.digest_time.hour, minute=settings.digest_time.minute,
                              second=0, microsecond=0)
    return local >= scheduled and not db.digest_exists(local.strftime("%Y-%m-%d"))


# --------------------------------------------------------------------------- #
class DigestBuilder:
    def __init__(self, settings: Settings, db: Database, http: HttpClient, llm: OllamaClient):
        self.settings = settings
        self.db = db
        self.http = http
        self.llm = llm
        self.matcher = WatchlistMatcher(settings.watchlist)
        self._known_tickers = set(settings.watchlist.companies)

    # ---- clustering -------------------------------------------------------
    async def _cluster(self, articles: list[Article], use_llm: bool) -> list[list[Article]]:
        by_id = {a.id: a for a in articles}
        uf = UnionFind()
        first_in_cluster: dict[int, int] = {}
        for a in articles:
            uf.find(a.id)
            if a.cluster_id is not None:
                if a.cluster_id in first_in_cluster:
                    uf.union(a.id, first_in_cluster[a.cluster_id])
                else:
                    first_in_cluster[a.cluster_id] = a.id

        # Index a longer history than the digest window so that the rarity of a
        # word is judged against several days of news, not just today's.
        history = self.db.recent_articles(96)
        window_ids = {a.id for a in articles}
        index = StoryIndex([h for h in history if h.id not in window_ids] + articles)
        borderline: list[tuple[float, Article, Article]] = []
        for score, a, b in index.pairs(BORDERLINE_LOW, only_ids=window_ids):
            if score >= DIGEST_THRESHOLD:
                uf.union(a.id, b.id)
            elif not use_llm and index.shared_rare_title_tokens(a, b) >= 2:
                uf.union(a.id, b.id)       # e.g. both headlines name the same threat group
            else:
                borderline.append((score, a, b))

        if use_llm and borderline:
            # Only spend LLM calls on pairs that involve likely digest stories.
            cutoff = sorted((a.score for a in articles), reverse=True)[
                min(len(articles), self.settings.digest_max_stories * 3) - 1
            ]
            checks = 0
            for score, a, b in borderline:
                if checks >= _MAX_LLM_PAIR_CHECKS:
                    break
                if uf.find(a.id) == uf.find(b.id) or max(a.score, b.score) < cutoff:
                    continue
                checks += 1
                answer = await self.llm.chat_json(
                    _SAME_EVENT_SYSTEM,
                    f"Headline A: {a.title}\nHeadline B: {b.title}\n\n"
                    'Answer as JSON: {"same_event": true or false}',
                    schema=_SAME_EVENT_SCHEMA, temperature=0.0, max_tokens=20,
                )
                if answer and answer.get("same_event") is True:
                    uf.union(a.id, b.id)

        groups: dict[int, list[Article]] = defaultdict(list)
        for a in articles:
            groups[uf.find(a.id)].append(by_id[a.id])
        return list(groups.values())

    # ---- selection --------------------------------------------------------
    @staticmethod
    def _pick_primary(group: list[Article]) -> Article:
        def key(a: Article):
            return (a.kind == "news", a.source_weight, min(len(a.text), 4000), a.score)
        return max(group, key=key)

    def _select(self, groups: list[list[Article]], limit: int) -> list[Story]:
        stories: list[Story] = []
        for group in groups:
            primary = self._pick_primary(group)
            related = sorted((a for a in group if a is not primary), key=lambda a: a.score, reverse=True)
            stories.append(Story(primary=primary, related=related, score=story_score(group)))
        stories.sort(key=lambda st: st.score, reverse=True)

        per_category_cap = max(2, math.ceil(limit / 2))
        category_counts: Counter = Counter()
        raw_cve_records = 0
        picked: list[Story] = []
        overflow: list[Story] = []
        for story in stories:
            category = story.primary.primary_category
            only_cve_records = all(a.kind == "nvd" for a in [story.primary, *story.related])
            if category_counts[category] >= per_category_cap or (only_cve_records and raw_cve_records >= 1):
                overflow.append(story)
                continue
            category_counts[category] += 1
            raw_cve_records += int(only_cve_records)
            picked.append(story)
            if len(picked) >= limit:
                break
        if len(picked) < limit:                    # not enough variety: fill with the best of the rest
            picked.extend(overflow[: limit - len(picked)])
        return picked

    # ---- per-story text ---------------------------------------------------
    async def _ensure_full_text(self, story: Story) -> None:
        """Fetch the article page for the story. Some sites block automated
        readers, so if the first outlet cannot be read, try the next one and
        promote whichever gives real text to be the story's primary article."""
        if not self.settings.fetch_full_text:
            return
        candidates = [story.primary] + [a for a in story.related if a.kind == "news"]
        best = story.primary
        for article in candidates[:3]:
            if article.kind != "news":
                continue
            if len(article.content) < 1200:
                full = await fetch_article_text(self.http, article.url)
                if len(full) > len(article.text):
                    article.content = full
                    if article.id:
                        self.db.set_content(article.id, full)
            if len(article.text) > len(best.text):
                best = article
            if len(best.text) >= 1200:
                break
        if best is not story.primary and len(best.text) > 2 * len(story.primary.text):
            story.related = [story.primary] + [a for a in story.related if a is not best]
            story.primary = best

    async def _source_text(self, story: Story) -> str:
        await self._ensure_full_text(story)
        primary = story.primary

        budget = int(min(9000, max(2500, (self.settings.llm_context_tokens - 1100) * 3.2)))
        parts = [truncate(primary.text, budget)]
        remaining = budget - len(parts[0])
        for other in story.related[:3]:
            if remaining < 300 or not other.text:
                break
            extra = f"\n\nAdditional reporting from {other.source}: {truncate(other.text, min(900, remaining))}"
            parts.append(extra)
            remaining -= len(extra)
        return "".join(parts)

    def _companies_line(self, text: str) -> tuple[str, list[str]]:
        hits = self.matcher.find(text)
        public = [f"{h.name} ({h.ticker})" for h in hits if h.ticker][:6]
        private = [f"{h.name} (private company, no ticker)" for h in hits if not h.ticker][:3]
        tickers = [h.ticker for h in hits if h.ticker][:6]
        line = "; ".join(public + private) or "none detected"
        return line, tickers

    def _extractive(self, story: Story, source_text: str) -> None:
        story.summary = first_sentences(source_text, 3, 620) or truncate(story.primary.title, 300)
        story.why_it_matters = _FALLBACK_WHY.get(
            story.primary.primary_category,
            "Review whether this affects your organisation, suppliers or tooling.",
        )
        # Without a model there is no analysis to offer; state only the checkable fact.
        named = [f"{h.name} ({h.ticker})" for h in self.matcher.find(story.primary.title) if h.ticker][:3]
        story.market_impact = (
            "Publicly traded companies named in the headline: " + ", ".join(named) + "." if named else ""
        )
        story.llm_generated = False

    async def _summarise(self, story: Story) -> None:
        source_text = await self._source_text(story)
        primary = story.primary
        companies_line, tickers = self._companies_line(f"{primary.title}. {source_text}")
        story.tickers = tickers

        if len(source_text) < _MIN_TEXT_FOR_LLM or not await self.llm.available():
            self._extractive(story, source_text)
            return

        user = (
            f"Headline: {primary.title}\n"
            f"Source: {primary.source}\n"
            f"Published: {primary.published_at:%Y-%m-%d %H:%M} UTC\n"
            f"Category: {', '.join(primary.categories)}\n"
            f"Outlets covering this story: {len(story.sources)}\n"
            f"Companies detected in the text: {companies_line}\n\n"
            f'ARTICLE TEXT:\n"""\n{source_text}\n"""\n\n'
            "Write the briefing entry as JSON with exactly these keys:\n"
            '- "summary": 3 to 4 sentences covering what happened, who or what is affected, and the '
            "current status (patch, exploitation, response), using only the article text.\n"
            '- "why_it_matters": 1 to 2 sentences on the practical significance for defenders and security '
            "teams (exposure, urgency, what to check or do).\n"
            '- "market_impact": 1 sentence on the potential market or investment implication, ONLY if the '
            "article involves a publicly traded company, a material breach, regulation, M&A, funding or "
            'earnings. Phrase it as a possibility, not advice. Otherwise the exact string "none".\n'
            '- "importance": an integer from 1 (minor) to 10 (urgent, widespread impact).'
        )

        allowed = set(tickers)
        for attempt in range(2):
            answer = await self.llm.chat_json(_SUMMARY_SYSTEM, user, schema=_SUMMARY_SCHEMA, max_tokens=600)
            if not answer:
                break
            summary = _clean_field(answer.get("summary"), 900)
            why = _clean_field(answer.get("why_it_matters"), 420)
            market = _clean_field(answer.get("market_impact"), 380)
            if _NONE_ANSWERS.match(market) or len(market) < 15:
                market = ""
            if len(summary) < 60 or not why:
                log.debug("LLM answer too thin for '%s' (attempt %d)", primary.title[:60], attempt + 1)
                continue

            check_against = f"{primary.title}\n{source_text}"
            problems = grounding_problems(
                f"{summary} {why} {market}", check_against, allowed, self._known_tickers
            )
            if problems:
                log.info("Ungrounded detail rejected for '%s': %s", primary.title[:60], "; ".join(problems))
                user += (
                    "\n\nYour previous answer contained details that are not in the article text ("
                    + "; ".join(problems)
                    + "). Rewrite it using only what the article text states."
                )
                continue

            try:
                story.importance = max(1, min(10, int(answer.get("importance", 5))))
            except (TypeError, ValueError):
                story.importance = 5
            story.summary, story.why_it_matters, story.market_impact = summary, why, market
            story.llm_generated = True
            return

        self._extractive(story, source_text)

    # ---- overview ---------------------------------------------------------
    async def _overview(self, stories: list[Story], continuing: list[ContinuingStory],
                        considered: int, sources: int) -> str:
        """Opening summary: today's new stories, then any earlier story that is
        still developing. At most eight sentences."""
        counts = Counter(st.primary.primary_category for st in stories)
        themes = ", ".join(f"{name} ({n})" for name, n in counts.most_common(3))
        if stories:
            fallback = (
                f"{len(stories)} new stories selected from {considered} articles across {sources} sources "
                f"in the last {self.settings.digest_lookback_hours} hours. Leading themes: {themes}."
            )
        else:
            fallback = (
                f"No new stories since the previous briefing: the {considered} articles collected in the last "
                f"{self.settings.digest_lookback_hours} hours cover stories already reported."
            )
        if continuing:
            fallback += " Still developing from earlier briefings: " + "; ".join(c.title for c in continuing) + "."
        if not (stories or continuing) or not await self.llm.available():
            return fallback
        if stories and not any(st.llm_generated for st in stories):
            return fallback

        listing = "\n".join(f"{i}. {st.primary.title}: {st.summary}" for i, st in enumerate(stories, 1))
        prompt = f"Today's new stories:\n{listing or '(none today)'}\n\n"
        ongoing = ""
        if continuing:
            ongoing = "\n".join(f"- {c.title} ({c.source}): {c.teaser}" for c in continuing)
            prompt += (
                "Stories that an EARLIER briefing already covered and that have new reporting today:\n"
                f"{ongoing}\n\n"
            )
        prompt += (
            f"Write the opening of the briefing in at most {_OVERVIEW_MAX_SENTENCES} sentences. "
            "Start with a bottom-line-up-front overview of today's new stories: name the one or two most "
            "urgent and the common thread, if there is one."
        )
        if continuing:
            prompt += (
                " Then, for each earlier story listed, add one sentence saying it is still developing and "
                "what the new reporting adds. Do not present those as new."
            )
        prompt += ' Use only the text above. Answer as JSON: {"overview": "..."}'

        answer = await self.llm.chat_json(_OVERVIEW_SYSTEM, prompt, schema=_OVERVIEW_SCHEMA, max_tokens=460)
        overview = _clean_field((answer or {}).get("overview"), _OVERVIEW_MAX_CHARS)
        overview = " ".join(split_sentences(overview)[:_OVERVIEW_MAX_SENTENCES])
        if len(overview) < 40:
            return fallback
        source_text = f"{listing}\n{ongoing}"
        if grounding_problems(overview, source_text, {t for st in stories for t in st.tickers}, self._known_tickers):
            log.info("Overview contained ungrounded details; using the factual fallback")
            return fallback
        return overview

    # ---- repeats ----------------------------------------------------------
    def _split_new_from_covered(
        self, groups: list[list[Article]], featured_ids: set[int], window_ids: set[int]
    ) -> tuple[list[list[Article]], list[ContinuingStory], list[int]]:
        """Separate stories no digest has covered from ones an earlier digest did.
        A covered story with fresh articles becomes a 'still developing' note;
        a covered story with nothing new is dropped."""
        new_groups: list[list[Article]] = []
        ongoing: list[tuple[float, ContinuingStory, list[int]]] = []
        for group in groups:
            in_window = [a for a in group if a.id in window_ids]
            if not in_window:
                continue                              # only old, already-covered articles
            if not any(a.id in featured_ids for a in group):
                new_groups.append(in_window)
                continue
            fresh = [a for a in in_window if a.id not in featured_ids]
            if not fresh:
                continue                              # the same articles as last time: a pure repeat
            best = self._pick_primary(fresh)
            ongoing.append((
                story_score(fresh),
                ContinuingStory(
                    title=best.title, url=best.url, source=best.source,
                    teaser=first_sentences(best.text, 2, 320),
                    new_reports=len({a.source for a in fresh}),
                ),
                [a.id for a in fresh],
            ))
        ongoing.sort(key=lambda item: item[0], reverse=True)
        ongoing = ongoing[:_MAX_CONTINUING]
        return new_groups, [c for _, c, _ in ongoing], [i for _, _, ids in ongoing for i in ids]

    # ---- public -----------------------------------------------------------
    async def build(self, now: datetime | None = None) -> Digest:
        s = self.settings
        now = now or utcnow()
        local_now = now.astimezone(s.timezone)
        date_label = f"{local_now:%A, %B} {local_now.day}, {local_now.year}"
        date_key = f"{local_now:%Y-%m-%d}"

        articles = [a for a in self.db.recent_articles(s.digest_lookback_hours) if a.id is not None]
        sources = len({a.source for a in articles})
        llm_ok = await self.llm.available()
        empty = Digest(date_label, date_key, "", [], len(articles), sources,
                       self.llm.model if llm_ok else "", 0.0, s.digest_lookback_hours)
        if not articles:
            return empty

        for a in articles:
            a.score = score_article(a, self.matcher.mentions_any(f"{a.title}. {a.text[:3000]}"), now)

        # Stories a recent digest already covered are clustered together with
        # today's articles, so new coverage of an old story is recognised as such.
        window_ids = {a.id for a in articles}
        featured = self.db.featured_articles(_NO_REPEAT_DAYS)
        featured_ids = {a.id for a in featured}
        anchors = [a for a in featured if a.id not in window_ids]
        for a in anchors:
            a.score = score_article(a, False, now)

        all_groups = await self._cluster(articles + anchors, use_llm=llm_ok)
        groups, continuing, continuing_ids = self._split_new_from_covered(all_groups, featured_ids, window_ids)
        limit = s.digest_max_stories + (_EXTRA_CANDIDATES if llm_ok else 0)
        stories = self._select(groups, limit)
        log.info("Digest: %d articles -> %d new stories (%d already covered, %d of those still developing) "
                 "-> summarising top %d", len(articles), len(groups),
                 len(all_groups) - len(groups), len(continuing), len(stories))

        for i, story in enumerate(stories, 1):
            try:
                await self._summarise(story)
            except Exception:  # one bad story must not sink the whole digest
                log.exception("Summarising failed for '%s'; using extract", story.primary.title[:80])
                self._extractive(story, story.primary.text)
            log.info("Digest: story %d/%d ready (%s)", i, len(stories),
                     "LLM" if story.llm_generated else "extract")

        # Blend the analyst-style rating into the final order, then trim.
        for story in stories:
            if story.llm_generated:
                story.score = round(story.score + (story.importance - 5) * 0.6, 2)
        stories.sort(key=lambda st: st.score, reverse=True)
        stories = stories[: s.digest_max_stories]

        def minutes(items: list[Story]) -> float:
            words = sum(
                word_count(st.primary.title) + word_count(st.summary)
                + word_count(st.why_it_matters) + word_count(st.market_impact) + 6
                for st in items
            )
            return (words + 60) / _WORDS_PER_MINUTE

        while len(stories) > _MIN_STORIES and minutes(stories) > _MAX_READING_MINUTES:
            dropped = stories.pop()
            log.info("Digest trimmed to stay under %d minutes: dropped '%s'",
                     int(_MAX_READING_MINUTES), dropped.primary.title[:70])

        used_llm = any(st.llm_generated for st in stories)
        overview = await self._overview(stories, continuing, len(articles), sources)
        return Digest(
            continuing=continuing,
            continuing_article_ids=continuing_ids,
            date_label=date_label,
            date_key=date_key,
            overview=overview,
            stories=stories,
            articles_considered=len(articles),
            sources_considered=sources,
            model=self.llm.model if used_llm else "",
            reading_minutes=round(minutes(stories), 1),
            window_hours=s.digest_lookback_hours,
        )
