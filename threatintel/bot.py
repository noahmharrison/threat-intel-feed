"""Discord bot: posts new articles to #news-feed as they are found and the
daily briefing to #daily-digest.

Rate-limit protection: discord.py already queues requests and honours
Discord's 429 responses; on top of that, posts are spaced out and capped per
cycle so the bot never approaches the limits in the first place.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime, timedelta

import discord
from discord import app_commands

from .config import Settings
from .db import Database
from .digest import DigestBuilder, digest_is_due
from .formatting import digest_markdown, digest_messages, feed_embed
from .http import HttpClient
from .llm import OllamaClient
from .mailer import SubscriberListError, fetch_subscribers, recipient_key, render_email, send_all
from .models import Digest, utcnow
from .pipeline import Pipeline

log = logging.getLogger(__name__)


class ThreatIntelBot(discord.Client):
    def __init__(self, settings: Settings, start_scheduler: bool = True):
        """start_scheduler=False gives a bot that never opens the gateway
        connection: the caller logs in and calls run_once() (GitHub Actions mode)."""
        self._start_scheduler = start_scheduler
        intents = discord.Intents.none()
        intents.guilds = True                      # no privileged intents needed
        super().__init__(intents=intents, allowed_mentions=discord.AllowedMentions.none())
        self.settings = settings
        self.tree = app_commands.CommandTree(self)

        self.db = Database(settings.db_path)
        self.http_client = HttpClient(settings.user_agent)
        self.llm = OllamaClient(
            settings.ollama_url, settings.ollama_model, settings.llm_timeout,
            settings.llm_context_tokens, settings.llm_enabled,
        )
        self.pipeline = Pipeline(settings, self.db, self.http_client, self.llm)
        self.digest_builder = DigestBuilder(settings, self.db, self.http_client, self.llm)

        self._scheduler_task: asyncio.Task | None = None
        self._digest_lock = asyncio.Lock()
        self._cached_digest: tuple[str, Digest] | None = None
        self._commands_synced = False
        self._channel_errors: set[int] = set()
        self._last_cycle: datetime | None = None
        self._last_report = "no cycle yet"
        self._started = datetime.now(settings.timezone)
        self._register_commands()

    # ------------------------------------------------------------------ #
    # lifecycle
    # ------------------------------------------------------------------ #
    async def setup_hook(self) -> None:
        await self.http_client.start()
        if self._start_scheduler:
            self._scheduler_task = asyncio.create_task(self._scheduler(), name="threatintel-scheduler")

    async def on_ready(self) -> None:
        log.info("Connected to Discord as %s (in %d server(s))", self.user, len(self.guilds))
        if not self.guilds:
            log.warning("The bot is not in any server yet. Invite it with the URL from the README.")
        if not self._commands_synced:
            self._commands_synced = True
            for guild in self.guilds:
                try:
                    self.tree.copy_global_to(guild=guild)
                    await self.tree.sync(guild=guild)
                except discord.HTTPException as exc:
                    log.warning(
                        "Slash commands not registered in '%s' (%s). Re-invite the bot with the "
                        "'applications.commands' scope if you want /intel commands.", guild.name, exc,
                    )

    async def close(self) -> None:
        if self._scheduler_task:
            self._scheduler_task.cancel()
            try:
                await self._scheduler_task
            except (asyncio.CancelledError, Exception):
                pass
        await self.http_client.close()
        await self.llm.close()
        await super().close()
        self.db.close()

    # ------------------------------------------------------------------ #
    # scheduler
    # ------------------------------------------------------------------ #
    async def _scheduler(self) -> None:
        await self.wait_until_ready()
        interval = self.settings.poll_interval_minutes * 60
        ok, message = await self.llm.health()
        log.log(logging.INFO if ok else logging.WARNING, "LLM: %s", message)
        log.info(
            "Scheduler started: polling %d feeds every %d min, digest daily at %s %s",
            len(self.settings.active_feeds), self.settings.poll_interval_minutes,
            self.settings.digest_time.strftime("%H:%M"), self.settings.timezone_name,
        )
        while not self.is_closed():
            started = time.monotonic()
            try:
                await self._cycle()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("Cycle failed; trying again at the next interval")
            await asyncio.sleep(max(30.0, interval - (time.monotonic() - started)))

    async def _cycle(self) -> None:
        await self.run_once()

    async def run_once(self, feed: bool = True, digest: str = "auto", email_forced: bool = False) -> bool:
        """One complete cycle. `digest` is "auto" (post if due), "skip" or
        "force". A forced digest is emailed to subscribers only when
        `email_forced` is set. Returns False when a channel could not be used."""
        if feed:
            report = await self.pipeline.collect()
            self._last_cycle = datetime.now(self.settings.timezone)
            self._last_report = report.summary()
            log.info("Cycle: %s", self._last_report)
            await self._post_pending()
        if digest == "auto":
            await self._maybe_digest()
        elif digest == "force":
            await self.run_digest(manual=True, email=email_forced)
        await self._flush_email()
        self.pipeline.housekeeping()
        return not self._channel_errors

    # ------------------------------------------------------------------ #
    # channels
    # ------------------------------------------------------------------ #
    async def _channel(self, channel_id: int, setting_name: str):
        channel = self.get_channel(channel_id)
        if channel is None:
            try:
                channel = await self.fetch_channel(channel_id)
            except discord.NotFound:
                self._channel_error(channel_id, f"{setting_name}={channel_id}: no such channel. Check the ID in .env.")
                return None
            except discord.Forbidden:
                self._channel_error(
                    channel_id,
                    f"{setting_name}={channel_id}: the bot cannot see this channel. Invite the bot to the "
                    "server and give it View Channel permission there.",
                )
                return None
            except discord.HTTPException as exc:
                log.warning("Could not look up channel %s: %s", channel_id, exc)
                return None
        if not isinstance(channel, discord.abc.Messageable):
            self._channel_error(channel_id, f"{setting_name}={channel_id} is not a text channel.")
            return None
        self._channel_errors.discard(channel_id)
        return channel

    def _channel_error(self, channel_id: int, message: str) -> None:
        if channel_id not in self._channel_errors:     # log once, not every cycle
            self._channel_errors.add(channel_id)
            log.error(message)

    # ------------------------------------------------------------------ #
    # #news-feed
    # ------------------------------------------------------------------ #
    async def _post_pending(self) -> None:
        s = self.settings
        pending = self.db.pending_posts(s.max_posts_per_cycle)
        if not pending:
            return
        channel = await self._channel(s.news_channel_id, "NEWS_FEED_CHANNEL_ID")
        if channel is None:
            return

        posted = 0
        for article in pending:
            try:
                await channel.send(embed=feed_embed(article))
            except discord.Forbidden:
                self._channel_error(
                    s.news_channel_id,
                    "The bot may not post in #news-feed. Give it Send Messages and Embed Links there.",
                )
                break
            except discord.HTTPException as exc:
                if exc.status == 400:
                    # Discord rejected this specific payload; retrying will not help.
                    log.warning("Discord rejected a post, skipping it: %s (%s)", article.url, exc)
                    self.db.mark_skipped(article.id, f"discord 400: {exc.text[:80]}")
                    continue
                log.warning("Posting paused (%s); the queue will resume next cycle", exc)
                break
            except (OSError, asyncio.TimeoutError) as exc:
                log.warning("Network problem while posting (%s); will resume next cycle", exc)
                break
            self.db.mark_posted(article.id)
            posted += 1
            await asyncio.sleep(s.post_delay_seconds)

        remaining = self.db.pending_count()
        log.info("Posted %d article(s) to #news-feed%s", posted,
                 f"; {remaining} still queued" if remaining else "")

    # ------------------------------------------------------------------ #
    # #daily-digest
    # ------------------------------------------------------------------ #
    def _next_digest_time(self) -> datetime:
        now = datetime.now(self.settings.timezone)
        scheduled = now.replace(
            hour=self.settings.digest_time.hour, minute=self.settings.digest_time.minute,
            second=0, microsecond=0,
        )
        if now >= scheduled and self.db.digest_exists(now.strftime("%Y-%m-%d")):
            scheduled += timedelta(days=1)
        return scheduled

    async def _maybe_digest(self) -> None:
        """Post today's digest once the scheduled time has passed.

        Checking every cycle (rather than sleeping until a clock time) means a
        PC that was asleep or switched off at the scheduled time still gets its
        digest as soon as it is back.
        """
        if not digest_is_due(self.settings, self.db):
            return
        await self.run_digest(manual=False)

    async def run_digest(self, manual: bool = False, email: bool | None = None) -> bool:
        """Build and post the digest. Returns True when it reached Discord.
        The scheduled digest is also queued for email; a manual one only when asked."""
        send_email = (not manual) if email is None else email
        s = self.settings
        async with self._digest_lock:
            channel = await self._channel(s.digest_channel_id, "DAILY_DIGEST_CHANNEL_ID")
            if channel is None:
                return False

            date_key = datetime.now(s.timezone).strftime("%Y-%m-%d")
            if not manual and self._cached_digest and self._cached_digest[0] == date_key:
                digest = self._cached_digest[1]         # built earlier, posting failed
            else:
                log.info("Building the daily digest%s...", " (manual request)" if manual else "")
                digest = await self.digest_builder.build()
                if not manual:
                    self._cached_digest = (date_key, digest)

            sent = 0
            try:
                for embeds in digest_messages(digest):
                    await channel.send(embeds=embeds)
                    sent += 1
                    await asyncio.sleep(1.0)
            except discord.Forbidden:
                self._channel_error(
                    s.digest_channel_id,
                    "The bot may not post in #daily-digest. Give it Send Messages and Embed Links there.",
                )
            except (discord.HTTPException, OSError, asyncio.TimeoutError) as exc:
                log.warning("Posting the digest failed part-way (%s)", exc)

            if sent == 0:
                log.warning("Digest not delivered; it will be retried next cycle")
                return False

            self.db.record_digest(
                f"manual-{date_key}" if manual else date_key,
                len(digest.stories), digest.model, digest_markdown(digest),
                article_ids=digest.featured_article_ids,
            )
            self._cached_digest = None
            log.info("Digest posted: %d stories, about %.1f min read, model=%s",
                     len(digest.stories), digest.reading_minutes, digest.model or "none (extractive)")
            if send_email:
                self._queue_email(digest)
            return True

    # ------------------------------------------------------------------ #
    # email to subscribers (optional)
    # ------------------------------------------------------------------ #
    def _queue_email(self, digest: Digest) -> None:
        """Store the rendered email so delivery can be retried on later cycles.
        Only the digest text is stored; never any subscriber address."""
        if not self.settings.email_ready or not (digest.stories or digest.continuing):
            return
        subject, text_body, html_body = render_email(digest, self.settings)
        self.db.set("email_pending", json.dumps({
            "created": utcnow().isoformat(), "subject": subject, "text": text_body, "html": html_body, "done": [],
        }))

    async def _flush_email(self) -> None:
        """Send a queued digest email to every subscriber who has not had it yet."""
        raw = self.db.get("email_pending")
        if not raw:
            return
        s = self.settings
        try:
            pending = json.loads(raw)
            created = datetime.fromisoformat(pending["created"])
            subject, text_body, html_body = pending["subject"], pending["text"], pending["html"]
        except (ValueError, KeyError, TypeError):
            self.db.delete("email_pending")
            return
        if not s.email_ready:
            self.db.delete("email_pending")
            return
        if utcnow() - created > timedelta(hours=20):
            log.warning("Giving up on emailing the digest queued %s: it is too old to be useful", created.date())
            self.db.delete("email_pending")
            return

        try:
            subscribers = await fetch_subscribers(self.http_client, s)
        except SubscriberListError as exc:
            log.warning("Digest email not sent yet: %s. Will retry next cycle.", exc)
            return

        done = set(pending.get("done") or [])
        todo = [address for address in subscribers if recipient_key(s, address) not in done]
        if not todo:
            log.info("Digest email: %d subscriber(s), nothing left to send", len(subscribers))
            self.db.delete("email_pending")
            return

        outcome = await asyncio.to_thread(send_all, s, subject, text_body, html_body, todo)
        done.update(recipient_key(s, address) for address in outcome.sent + outcome.rejected)
        if outcome.error:
            pending["done"] = sorted(done)
            self.db.set("email_pending", json.dumps(pending))
            log.warning("Digest emailed to %d of %d subscriber(s), then stopped: %s. The rest will be retried.",
                        len(outcome.sent), len(todo), outcome.error)
            return
        self.db.delete("email_pending")
        log.info("Digest emailed to %d subscriber(s)%s", len(outcome.sent),
                 f"; {len(outcome.rejected)} address(es) refused by the mail server" if outcome.rejected else "")

    # ------------------------------------------------------------------ #
    # slash commands (/intel ...), limited to members with Manage Server
    # ------------------------------------------------------------------ #
    def _register_commands(self) -> None:
        group = app_commands.Group(
            name="intel",
            description="Threat intel feed controls",
            default_permissions=discord.Permissions(manage_guild=True),
            guild_only=True,
        )

        @group.command(name="status", description="Show collector, queue and LLM status")
        async def status(interaction: discord.Interaction) -> None:
            stats = self.db.stats()
            ok, llm_message = await self.llm.health()
            failing = self.db.failing_feeds(3)
            next_digest = self._next_digest_time()
            embed = discord.Embed(title="Threat Intel Feed status", colour=0x2C3E50)
            embed.add_field(name="Articles (24 h)", value=str(stats["last24"]), inline=True)
            embed.add_field(name="Posted (24 h)", value=str(stats["posted24"]), inline=True)
            embed.add_field(name="Queued", value=str(stats["pending"]), inline=True)
            embed.add_field(name="Sources", value=f"{len(self.settings.active_feeds)} feeds + KEV/NVD", inline=True)
            embed.add_field(name="Failing feeds", value=str(len(failing)), inline=True)
            embed.add_field(name="Next digest", value=f"<t:{int(next_digest.timestamp())}:R>", inline=True)
            embed.add_field(name="Local LLM", value=("OK: " if ok else "Unavailable: ") + llm_message[:900], inline=False)
            last = f"<t:{int(self._last_cycle.timestamp())}:R>" if self._last_cycle else "not yet"
            embed.add_field(name="Last cycle", value=f"{last}\n`{self._last_report[:900]}`", inline=False)
            await interaction.response.send_message(embed=embed, ephemeral=True)

        @group.command(name="sources", description="List sources and any that are failing")
        async def sources(interaction: discord.Interaction) -> None:
            failing = {row["url"]: row for row in self.db.failing_feeds(3)}
            lines = []
            for feed in self.settings.active_feeds:
                row = failing.get(feed.url)
                mark = "⚠️" if row else "✅"
                extra = f" ({row['last_error']})" if row else ""
                lines.append(f"{mark} {feed.name}{extra}")
            text = "\n".join(lines)
            if len(text) > 3900:
                text = text[:3900] + "\n..."
            embed = discord.Embed(title=f"Sources ({len(lines)})", description=text, colour=0x2C3E50)
            await interaction.response.send_message(embed=embed, ephemeral=True)

        @group.command(name="digest", description="Build and post a digest now")
        async def digest_now(interaction: discord.Interaction) -> None:
            if self._digest_lock.locked():
                await interaction.response.send_message("A digest is already being built.", ephemeral=True)
                return
            await interaction.response.send_message(
                "Building a digest now. It will appear in the digest channel in a few minutes "
                "(longer on CPU-only machines).", ephemeral=True,
            )
            task = asyncio.create_task(self.run_digest(manual=True), name="manual-digest")
            task.add_done_callback(_log_task_failure)

        self.tree.add_command(group)


def _log_task_failure(task: asyncio.Task) -> None:
    if not task.cancelled() and task.exception() is not None:
        log.error("Background task %s failed", task.get_name(), exc_info=task.exception())


def run_bot(settings: Settings) -> int:
    """Start the bot and block until it stops. Returns a process exit code."""
    bot = ThreatIntelBot(settings)
    try:
        bot.run(settings.discord_token, log_handler=None)
    except discord.LoginFailure:
        log.error(
            "Discord rejected the bot token. Copy a fresh token from the Developer Portal "
            "(your application -> Bot -> Reset Token) into DISCORD_TOKEN in .env."
        )
        return 2
    except discord.PrivilegedIntentsRequired:
        log.error("Discord refused the requested intents (this bot needs none; check the Developer Portal).")
        return 2
    except (OSError, discord.DiscordException) as exc:
        log.error("Could not stay connected to Discord: %s: %s", type(exc).__name__, exc)
        return 1
    return 0
