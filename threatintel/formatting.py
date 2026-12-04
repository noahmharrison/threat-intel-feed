"""Discord message formatting for both channels, plus a Markdown rendering of
the digest for dry runs and the local archive.

Discord limits respected here: embed title 256, description 4096, field value
1024, footer 2048, 10 embeds and 6000 characters of embed text per message.
"""

from __future__ import annotations

import discord

from .models import Article, Digest, Story
from .textutil import truncate

_EMBED_TEXT_BUDGET = 5600        # stay clear of the 6000-character hard limit
_MAX_EMBEDS_PER_MESSAGE = 10

_STYLE: dict[str, tuple[str, int]] = {
    "Vulnerability": ("\U0001F6E1️", 0xE67E22),      # shield, orange
    "Breach": ("\U0001F513", 0xE74C3C),                  # open lock, red
    "Threat Actor": ("\U0001F3AF", 0x8E44AD),            # target, purple
    "Malware": ("\U0001F9A0", 0xC0392B),                 # microbe, dark red
    "Security Research": ("\U0001F52C", 0x3498DB),       # microscope, blue
    "Industry News": ("\U0001F3E2", 0x7F8C8D),           # office, grey
    "Market Impact": ("\U0001F4C8", 0x27AE60),           # chart, green
    "AI": ("\U0001F916", 0x1ABC9C),                      # robot, teal
    "Technology": ("\U0001F4A1", 0x2980B9),              # bulb, blue
    "Policy & Law": ("⚖️", 0x95A5A6),          # scales, grey
    "Security News": ("\U0001F4F0", 0x5D6D7E),           # newspaper, slate
}
_DIGEST_COLOUR = 0x2C3E50


def category_tag(categories: list[str]) -> str:
    names = categories or ["Security News"]
    return "  ".join(f"{_STYLE.get(n, _STYLE['Security News'])[0]} {n}" for n in names)


def category_colour(categories: list[str]) -> int:
    return _STYLE.get((categories or ["Security News"])[0], _STYLE["Security News"])[1]


# --------------------------------------------------------------------------- #
# #news-feed
# --------------------------------------------------------------------------- #
def feed_embed(article: Article) -> discord.Embed:
    """One article for #news-feed: title, source, time, link, category. No summary."""
    ts = int(article.published_at.timestamp())
    embed = discord.Embed(
        title=truncate(article.title, 256),
        url=article.url,
        colour=category_colour(article.categories),
    )
    embed.add_field(name="Source", value=truncate(article.source, 100), inline=True)
    # <t:...> renders in each reader's own time zone.
    embed.add_field(name="Published", value=f"<t:{ts}:f> (<t:{ts}:R>)", inline=True)
    embed.add_field(name="Category", value=category_tag(article.categories), inline=True)
    if len(article.url) <= 1000:
        embed.add_field(name="Link", value=article.url, inline=False)
    return embed


def feed_text(article: Article) -> str:
    """Plain-text version of a feed post (dry runs and logs)."""
    return (
        f"[{', '.join(article.categories) or 'Security News'}] {article.title}\n"
        f"    {article.source} | {article.published_at:%Y-%m-%d %H:%M} UTC | {article.url}"
    )


# --------------------------------------------------------------------------- #
# #daily-digest
# --------------------------------------------------------------------------- #
def _embed_size(embed: discord.Embed) -> int:
    return len(embed)


def _story_embed(number: int, story: Story) -> discord.Embed:
    primary = story.primary
    embed = discord.Embed(
        title=truncate(f"{number}. {primary.title}", 256),
        url=primary.url,
        description=truncate(story.summary, 1500),
        colour=category_colour(primary.categories),
    )
    if story.why_it_matters:
        embed.add_field(name="Why it matters", value=truncate(story.why_it_matters, 600), inline=False)
    if story.market_impact:
        embed.add_field(name="Potential market impact", value=truncate(story.market_impact, 500), inline=False)

    source_line = f"[{primary.source}]({primary.url})"
    others = [s for s in story.sources if s != primary.source]
    if others:
        source_line += "  ·  also covered by " + ", ".join(others[:4])
    embed.add_field(name="Source", value=truncate(source_line, 1000), inline=False)

    footer = category_tag(primary.categories)
    if not story.llm_generated:
        footer += "  ·  extract from the article (no LLM summary)"
    embed.set_footer(text=truncate(footer, 300))
    return embed


def digest_messages(digest: Digest) -> list[list[discord.Embed]]:
    """The digest as a list of messages, each a list of embeds within Discord's limits."""
    header = discord.Embed(
        title=truncate(f"Daily Cyber Intelligence Brief — {digest.date_label}", 256),
        colour=_DIGEST_COLOUR,
    )
    if not digest.stories and not digest.continuing:
        header.description = digest.overview or (
            f"No relevant articles were collected in the last {digest.window_hours} hours, so there is "
            "nothing to report today. If this is unexpected, run `python -m threatintel check-feeds`."
        )
        return [[header]]

    description = truncate(digest.overview, 2400)
    if digest.continuing:
        # Earlier stories with new reporting: named and linked here, not repeated as entries.
        lines = [f"\u2022 [{truncate(c.title, 150)}]({c.url}) \u00B7 {c.source}" for c in digest.continuing
                 if len(c.url) <= 400]
        if lines:
            description += "\n\n**Still developing** (covered in an earlier digest)\n" + "\n".join(lines)
    header.description = truncate(description, 4000)
    header.set_footer(
        text=(
            f"{len(digest.stories)} {'story' if len(digest.stories) == 1 else 'stories'}  ·  about {max(1, round(digest.reading_minutes))} min read  ·  "
            f"selected from {digest.articles_considered} articles across {digest.sources_considered} sources "
            f"in the last {digest.window_hours} h"
        )
    )

    closing = discord.Embed(colour=_DIGEST_COLOUR)
    method = (
        f"Summaries written by the local model `{digest.model}` using only the text of the linked articles, "
        "then checked against that text."
        if digest.model
        else "Summaries are sentences extracted from the linked articles (no LLM was available)."
    )
    closing.description = (
        f"{method} Confirm details at the source before acting. "
        "Market notes are general observations, not investment advice."
    )

    embeds = [header, *(_story_embed(i, s) for i, s in enumerate(digest.stories, 1)), closing]

    messages: list[list[discord.Embed]] = []
    current: list[discord.Embed] = []
    size = 0
    for embed in embeds:
        embed_size = _embed_size(embed)
        if current and (size + embed_size > _EMBED_TEXT_BUDGET or len(current) >= _MAX_EMBEDS_PER_MESSAGE):
            messages.append(current)
            current, size = [], 0
        current.append(embed)
        size += embed_size
    if current:
        messages.append(current)
    return messages


def digest_markdown(digest: Digest) -> str:
    """Markdown rendering of the digest (dry runs, archive in the database)."""
    lines = [f"# Daily Cyber Intelligence Brief - {digest.date_label}", ""]
    if not digest.stories and not digest.continuing:
        lines.append(digest.overview
                     or f"No relevant articles were collected in the last {digest.window_hours} hours.")
        return "\n".join(lines)
    lines += [digest.overview, ""]
    if digest.continuing:
        lines.append("**Still developing** (covered in an earlier digest):")
        # No "**URL:**" lines here: those mark full entries in the archive.
        lines += [f"- {c.title} ({c.source}) <{c.url}>" for c in digest.continuing]
        lines.append("")
    lines += [
        f"_{len(digest.stories)} {'story' if len(digest.stories) == 1 else 'stories'}, about {max(1, round(digest.reading_minutes))} min read, selected from "
        f"{digest.articles_considered} articles across {digest.sources_considered} sources "
        f"in the last {digest.window_hours} h._",
        "",
    ]
    for i, story in enumerate(digest.stories, 1):
        p = story.primary
        lines += [f"## {i}. {p.title}", ""]
        others = [s for s in story.sources if s != p.source]
        source = f"**Source:** {p.source}" + (f" (also covered by {', '.join(others[:4])})" if others else "")
        lines += [source, f"**URL:** {p.url}", f"**Category:** {', '.join(p.categories)}", "", story.summary, ""]
        if story.why_it_matters:
            lines += [f"**Why it matters:** {story.why_it_matters}", ""]
        if story.market_impact:
            lines += [f"**Potential market impact:** {story.market_impact}", ""]
        if not story.llm_generated:
            lines += ["_(Extract from the article; no LLM summary.)_", ""]
    lines.append(
        f"_Summaries by local model {digest.model}, grounded in the linked articles. Not investment advice._"
        if digest.model
        else "_Extractive summaries (no LLM available). Not investment advice._"
    )
    return "\n".join(lines)
