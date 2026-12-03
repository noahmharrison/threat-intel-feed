"""Command line entry point.

    python -m threatintel run            start the bot (normal operation)
    python -m threatintel doctor         check configuration, Ollama and Discord
    python -m threatintel check-feeds    fetch every source once and report which work
    python -m threatintel preview        collect + build a digest and print it; posts nothing
    python -m threatintel digest         print a digest from stored articles (--post to send it)
    python -m threatintel test-discord   send a test message to both channels
    python -m threatintel cycle          one collect/post cycle, then exit (GitHub Actions mode)
    python -m threatintel digest-due     print whether today's digest is due
    python -m threatintel email-check    check the sending mailbox and subscriber list
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from . import __version__
from .config import ROOT, ConfigError, Settings, load_settings
from .logging_setup import setup_logging

log = logging.getLogger("threatintel")


def _print(text: str = "") -> None:
    try:
        print(text)
    except UnicodeEncodeError:
        print(text.encode("ascii", "replace").decode("ascii"))


def _llm(settings: Settings):
    from .llm import OllamaClient

    return OllamaClient(settings.ollama_url, settings.ollama_model, settings.llm_timeout,
                        settings.llm_context_tokens, settings.llm_enabled)


# --------------------------------------------------------------------------- #
# run
# --------------------------------------------------------------------------- #
def _acquire_single_instance_lock(path: Path):
    """Hold an OS-level lock for the life of the process. Returns the open file,
    or None when another instance already holds it. The OS releases the lock
    automatically if the process dies, so a crash never leaves a stale lock."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(path, "a+")
    try:
        if sys.platform == "win32":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return None
    return handle


def cmd_run(settings: Settings, args: argparse.Namespace) -> int:
    problems = settings.discord_problems()
    if problems:
        for problem in problems:
            log.error(problem)
        log.error("Edit %s and try again (see README.md, 'Discord setup').", ROOT / ".env")
        return 2
    from .bot import run_bot

    lock = _acquire_single_instance_lock(settings.db_path.parent / "threatintel.lock")
    if lock is None:
        log.error("Threat Intel Feed is already running on this PC (a second copy would post duplicates). "
                  "Stop the other one first; see 'Stopping' in README.md.")
        return 3
    try:
        log.info("Threat Intel Feed %s starting", __version__)
        return run_bot(settings)
    finally:
        lock.close()


# --------------------------------------------------------------------------- #
# cycle / digest-due  (one-shot mode for schedulers such as GitHub Actions)
# --------------------------------------------------------------------------- #
async def _cycle(settings: Settings, feed: bool, digest: str, email_forced: bool = False) -> int:
    """Run one collect/post cycle over Discord's REST API and exit. No gateway
    connection is opened, so this suits a job that starts, works and stops."""
    import discord

    from .bot import ThreatIntelBot

    bot = ThreatIntelBot(settings, start_scheduler=False)
    try:
        async with bot:
            try:
                await bot.login(settings.discord_token)
            except discord.LoginFailure:
                log.error("Discord rejected the bot token (DISCORD_TOKEN).")
                return 2
            ok = await bot.run_once(feed=feed, digest=digest, email_forced=email_forced)
            return 0 if ok else 1
    except (OSError, discord.DiscordException, asyncio.TimeoutError) as exc:
        log.error("Cycle could not complete: %s: %s", type(exc).__name__, exc)
        return 1


def cmd_cycle(settings: Settings, args: argparse.Namespace) -> int:
    problems = settings.discord_problems()
    if problems:
        for problem in problems:
            log.error(problem.replace(" in .env", " (set it in .env, or as a repository secret on GitHub)"))
        return 2
    lock = _acquire_single_instance_lock(settings.db_path.parent / "threatintel.lock")
    if lock is None:
        log.error("Threat Intel Feed is already running against this database.")
        return 3
    try:
        digest = "force" if args.force_digest else ("skip" if args.feed_only else "auto")
        return asyncio.run(_cycle(settings, feed=not args.digest_only, digest=digest,
                                  email_forced=args.with_email))
    finally:
        lock.close()


async def _email_check(settings: Settings) -> int:
    """Verify the mailbox login and the subscriber list. Prints counts only,
    never addresses, so it is safe to run where logs are public."""
    from .http import HttpClient
    from .mailer import SubscriberListError, check_login, fetch_subscribers

    if not settings.smtp_username or not settings.smtp_password:
        _print("  [FAIL] SMTP_USERNAME and SMTP_PASSWORD are not both set")
        return 2
    failed = False
    ok, message = await asyncio.to_thread(check_login, settings)
    _print(f"  [{'OK' if ok else 'FAIL':^4}] Mailbox: {message}")
    failed |= not ok
    if not settings.subscribers_csv_url and not settings.email_extra_recipients:
        _print("  [FAIL] SUBSCRIBERS_CSV_URL is not set, so there is nobody to send to")
        return 1
    try:
        async with HttpClient(settings.user_agent) as http:
            subscribers = await fetch_subscribers(http, settings)
        _print(f"  [ OK ] Subscriber list readable: {len(subscribers)} active subscriber(s)")
    except SubscriberListError as exc:
        _print(f"  [FAIL] Subscriber list: {exc}")
        failed = True
    if not settings.subscribe_form_url:
        _print("  [WARN] SUBSCRIBE_FORM_URL is not set: emails will say 'reply to unsubscribe' instead of linking the form")
    return 1 if failed else 0


def cmd_digest_due(settings: Settings) -> int:
    """Print true/false. Under GitHub Actions also sets the step output 'due'."""
    import os

    from .db import Database
    from .digest import digest_is_due

    db = Database(settings.db_path)
    try:
        due = digest_is_due(settings, db)
    finally:
        db.close()
    _print("true" if due else "false")
    output_file = os.environ.get("GITHUB_OUTPUT")
    if output_file:
        with open(output_file, "a", encoding="utf-8") as handle:
            handle.write(f"due={'true' if due else 'false'}\n")
    return 0


# --------------------------------------------------------------------------- #
# check-feeds
# --------------------------------------------------------------------------- #
async def _check_feeds(settings: Settings) -> int:
    from .http import HttpClient, HttpError
    from .sources import kev, nvd, rss

    failures = 0
    async with HttpClient(settings.user_agent, retries=1) as http:
        _print(f"Checking {len(settings.active_feeds)} feeds (about a minute)...\n")
        results = await rss.fetch_all(http, None, settings.active_feeds)
        for result in sorted(results, key=lambda r: (r.status != "error", r.source.name.lower())):
            if result.status == "error":
                failures += 1
                _print(f"  [FAIL] {result.source.name:<40} {result.error}")
                _print(f"         {result.source.url}")
            else:
                newest = max((a.published_at for a in result.articles), default=None)
                when = newest.astimezone(settings.timezone).strftime("%Y-%m-%d %H:%M") if newest else "n/a"
                note = "" if result.articles else "  (feed is empty)"
                _print(f"  [ OK ] {result.source.name:<40} {len(result.articles):>3} entries, newest {when}{note}")

        if settings.kev.enabled:
            try:
                resp = await http.get(settings.kev.url, max_bytes=20_000_000)
                recent = kev.parse_kev(resp.body)
                _print(f"  [ OK ] {'CISA KEV catalogue':<40} {len(recent):>3} entries added in the last 3 days")
            except (HttpError, ValueError) as exc:
                failures += 1
                _print(f"  [FAIL] {'CISA KEV catalogue':<40} {exc}")
        if settings.nvd.enabled:
            found = await nvd.fetch_nvd(http, None, settings.nvd)
            _print(f"  [ OK ] {'NIST NVD API':<40} {len(found):>3} critical CVEs in the last 48 h"
                   if found else f"  [WARN] {'NIST NVD API':<40} no results (API slow/unreachable, or a quiet day)")

    _print()
    if failures:
        _print(f"{failures} source(s) failed. The bot skips failing sources and carries on, but a feed that")
        _print("keeps failing has probably moved: find its new RSS address and update config/feeds.yaml,")
        _print("or set 'enabled: false' on it.")
    else:
        _print("All sources responded.")
    return 0


# --------------------------------------------------------------------------- #
# preview / digest
# --------------------------------------------------------------------------- #
async def _preview(settings: Settings) -> int:
    from .db import Database
    from .digest import DigestBuilder
    from .formatting import digest_markdown, feed_text
    from .http import HttpClient
    from .pipeline import Pipeline

    db = Database(Path(":memory:"))            # throwaway: nothing is saved or posted
    llm = _llm(settings)
    try:
        async with HttpClient(settings.user_agent) as http:
            ok, message = await llm.health()
            _print(f"LLM: {message}\n")
            _print("Collecting from all sources...")
            report = await Pipeline(settings, db, http, llm).collect()
            _print(f"  {report.summary()}")
            if report.failed_names:
                _print(f"  failing: {', '.join(report.failed_names)}")

            pending = db.pending_posts(1000)
            _print(f"\n=== #news-feed: {len(pending)} article(s) would be posted "
                   f"(first-run window: last {settings.first_run_post_hours} h) ===\n")
            for article in pending[:40]:
                _print(feed_text(article))
            if len(pending) > 40:
                _print(f"... and {len(pending) - 40} more")

            _print("\n=== #daily-digest preview ===\n")
            if ok:
                _print("(building with the local model; this can take a few minutes on CPU)\n")
            digest = await DigestBuilder(settings, db, http, llm).build()
            _print(digest_markdown(digest))
    finally:
        await llm.close()
        db.close()
    return 0


async def _digest(settings: Settings, post: bool) -> int:
    from .db import Database
    from .digest import DigestBuilder
    from .formatting import digest_markdown, digest_messages
    from .http import HttpClient

    db = Database(settings.db_path)
    llm = _llm(settings)
    try:
        async with HttpClient(settings.user_agent) as http:
            digest = await DigestBuilder(settings, db, http, llm).build()
        _print(digest_markdown(digest))
        if not post:
            return 0
        problems = settings.discord_problems()
        if problems:
            _print("\nCannot post: " + "; ".join(problems))
            return 2
        import discord

        async with discord.Client(intents=discord.Intents.none()) as client:
            await client.login(settings.discord_token)
            channel = await client.fetch_channel(settings.digest_channel_id)
            for embeds in digest_messages(digest):
                await channel.send(embeds=embeds)
                await asyncio.sleep(1.0)
        _print("\nPosted to the digest channel.")
        return 0
    finally:
        await llm.close()
        db.close()


# --------------------------------------------------------------------------- #
# test-discord / doctor
# --------------------------------------------------------------------------- #
async def _discord_check(settings: Settings, send: bool) -> list[tuple[str, str]]:
    """Returns [(level, message)] where level is OK, WARN or FAIL."""
    import discord

    out: list[tuple[str, str]] = []
    try:
        async with discord.Client(intents=discord.Intents.none()) as client:
            try:
                await client.login(settings.discord_token)
            except discord.LoginFailure:
                return [("FAIL", "Discord rejected DISCORD_TOKEN. Reset the token in the Developer Portal "
                                 "(your application -> Bot -> Reset Token) and paste the new one into .env.")]
            out.append(("OK", f"Discord token accepted (bot user: {client.user})"))
            for label, channel_id in (("NEWS_FEED_CHANNEL_ID", settings.news_channel_id),
                                      ("DAILY_DIGEST_CHANNEL_ID", settings.digest_channel_id)):
                try:
                    channel = await client.fetch_channel(channel_id)
                except discord.NotFound:
                    out.append(("FAIL", f"{label}: channel {channel_id} does not exist. Re-copy the channel ID."))
                    continue
                except discord.Forbidden:
                    out.append(("FAIL", f"{label}: the bot cannot see channel {channel_id}. Invite the bot to "
                                        "the server and allow it to view that channel."))
                    continue
                name = getattr(channel, "name", str(channel_id))
                if not send:
                    out.append(("OK", f"{label}: found #{name}"))
                    continue
                try:
                    embed = discord.Embed(
                        title="Threat Intel Feed test message",
                        description="If you can read this, the bot can post here. You can delete this message.",
                        colour=0x27AE60,
                    )
                    await channel.send(embed=embed)
                    out.append(("OK", f"{label}: test message posted in #{name}"))
                except discord.Forbidden:
                    out.append(("FAIL", f"{label}: the bot can see #{name} but may not post. Give it "
                                        "Send Messages and Embed Links in that channel."))
    except (OSError, discord.DiscordException, asyncio.TimeoutError) as exc:
        out.append(("FAIL", f"Could not reach Discord: {type(exc).__name__}: {exc}"))
    return out


async def _test_discord(settings: Settings) -> int:
    problems = settings.discord_problems()
    if problems:
        for problem in problems:
            _print(f"  [FAIL] {problem}")
        return 2
    results = await _discord_check(settings, send=True)
    for level, message in results:
        _print(f"  [{level:^4}] {message}")
    return 1 if any(level == "FAIL" for level, _ in results) else 0


async def _doctor(settings: Settings) -> int:
    results: list[tuple[str, str]] = []
    v = sys.version_info
    results.append(("OK" if v >= (3, 10) else "FAIL",
                    f"Python {v.major}.{v.minor}.{v.micro}" + ("" if v >= (3, 10) else " (3.10 or newer required)")))
    results.append(("OK" if (ROOT / ".env").exists() else "FAIL",
                    ".env file found" if (ROOT / ".env").exists()
                    else "No .env file. Copy .env.example to .env and fill it in."))
    results.append(("OK", f"{len(settings.active_feeds)} feeds enabled; "
                          f"KEV {'on' if settings.kev.enabled else 'off'}, NVD {'on' if settings.nvd.enabled else 'off'}; "
                          f"{len(settings.watchlist.companies)} watchlist companies"))
    results.append(("OK", f"Digest daily at {settings.digest_time:%H:%M} {settings.timezone_name}; "
                          f"polling every {settings.poll_interval_minutes} min"))
    try:
        from .db import Database

        db = Database(settings.db_path)
        stats = db.stats()
        db.close()
        results.append(("OK", f"Database writable at {settings.db_path} ({stats['total']} articles stored)"))
    except Exception as exc:
        results.append(("FAIL", f"Database not usable at {settings.db_path}: {exc}"))

    llm = _llm(settings)
    try:
        ok, message = await llm.health()
    finally:
        await llm.close()
    if ok:
        results.append(("OK", message))
    else:
        results.append(("WARN", message + "  (The bot still runs; digests fall back to article extracts.)"))

    problems = settings.discord_problems()
    if problems:
        results.extend(("FAIL", p) for p in problems)
    else:
        results.extend(await _discord_check(settings, send=False))

    _print()
    for level, message in results:
        _print(f"  [{level:^4}] {message}")
    _print()
    failed = any(level == "FAIL" for level, _ in results)
    _print("Fix the FAIL items above, then run doctor again." if failed
           else "Ready. Next: python -m threatintel test-discord, then python -m threatintel run")
    return 1 if failed else 0


# --------------------------------------------------------------------------- #
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m threatintel", description="Threat Intel Feed for Discord")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("run", help="start the bot")
    sub.add_parser("doctor", help="check configuration, Ollama and Discord access")
    sub.add_parser("check-feeds", help="fetch every source once and report which work")
    sub.add_parser("preview", help="collect and print feed posts + digest without posting or saving")
    digest_parser = sub.add_parser("digest", help="build a digest from stored articles and print it")
    digest_parser.add_argument("--post", action="store_true", help="also post it to the digest channel")
    sub.add_parser("test-discord", help="send a test message to both channels")
    cycle_parser = sub.add_parser("cycle", help="run one collect/post cycle and exit (for GitHub Actions or cron)")
    cycle_parser.add_argument("--feed-only", action="store_true", help="collect and post the feed, skip the digest")
    cycle_parser.add_argument("--digest-only", action="store_true", help="skip collection; post the digest if due")
    cycle_parser.add_argument("--force-digest", action="store_true", help="post a digest now even if not due")
    cycle_parser.add_argument("--with-email", action="store_true",
                              help="with --force-digest: also email that digest to subscribers")
    sub.add_parser("email-check", help="check the sending mailbox and the subscriber list (prints counts only)")
    sub.add_parser("digest-due", help="print true/false: is today's digest due and not yet posted?")
    args = parser.parse_args(argv)
    command = args.command or "run"

    try:
        settings = load_settings()
    except ConfigError as exc:
        print(f"Configuration problem: {exc}", file=sys.stderr)
        return 2

    quiet = command in {"doctor", "check-feeds", "test-discord", "digest-due", "email-check"}
    setup_logging(settings.log_dir, "WARNING" if quiet else settings.log_level)

    try:
        if command == "run":
            return cmd_run(settings, args)
        if command == "doctor":
            return asyncio.run(_doctor(settings))
        if command == "check-feeds":
            return asyncio.run(_check_feeds(settings))
        if command == "preview":
            return asyncio.run(_preview(settings))
        if command == "digest":
            return asyncio.run(_digest(settings, args.post))
        if command == "test-discord":
            return asyncio.run(_test_discord(settings))
        if command == "cycle":
            return cmd_cycle(settings, args)
        if command == "digest-due":
            return cmd_digest_due(settings)
        if command == "email-check":
            return asyncio.run(_email_check(settings))
    except KeyboardInterrupt:
        _print("\nStopped.")
        return 130
    parser.print_help()
    return 2
