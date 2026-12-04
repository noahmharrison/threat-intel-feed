"""End-to-end tests against a local mock of the feeds, article pages and Ollama.

Nothing here touches the real internet or Discord. The Discord side is tested
by handing the bot a fake channel that records what would have been sent.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import time as dtime
from pathlib import Path
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from aiohttp import web                                                  # noqa: E402

from mock_server import HITS, MockLLM, build_app                              # noqa: E402
from threatintel.config import FeedSource, KevConfig, NvdConfig, Settings, Watchlist  # noqa: E402
from threatintel.db import Database                                      # noqa: E402
from threatintel.digest import DigestBuilder                             # noqa: E402
from threatintel.formatting import digest_markdown                       # noqa: E402
from threatintel.http import HttpClient                                  # noqa: E402
from threatintel.llm import OllamaClient                                 # noqa: E402
from threatintel.models import FILTERED, PENDING, SKIPPED       # noqa: E402
from threatintel.pipeline import Pipeline                                # noqa: E402
from threatintel.sources import nvd as nvd_module                        # noqa: E402


def make_settings(base: str, db_path: Path, **overrides) -> Settings:
    values = dict(
        discord_token="test-token", news_channel_id=111111111111111111, digest_channel_id=222222222222222222,
        timezone=ZoneInfo("America/Phoenix"), timezone_name="America/Phoenix", digest_time=dtime(0, 0),
        poll_interval_minutes=15, llm_enabled=True, ollama_url=base, ollama_model="mock",
        llm_timeout=20, llm_context_tokens=4096, llm_classify="ambiguous",
        feed_max_age_hours=24, first_run_post_hours=3, max_posts_per_cycle=20, post_delay_seconds=0.5,
        suppress_near_duplicates=True, digest_max_stories=8, digest_lookback_hours=24, fetch_full_text=True,
        db_path=db_path, log_dir=db_path.parent, log_level="INFO", retention_days=30, user_agent="test-agent",
        feeds=[
            FeedSource("Mock Bleeping", f"{base}/feed/a.xml", 3),
            FeedSource("Mock Record", f"{base}/feed/b.xml", 3),
            FeedSource("Mock General", f"{base}/feed/general.xml", 1, strict=True),
            FeedSource("Mock Blocked", f"{base}/feed/html", 2),
            FeedSource("Mock Flaky", f"{base}/feed/flaky", 2),
        ],
        kev=KevConfig(True, f"{base}/kev.json", 60),
        nvd=NvdConfig(True, f"{base}/nvd", 120, 9.0, 5, True, True),
        watchlist=Watchlist({"FTNT": ("Fortinet", "FortiWeb"), "PANW": ("Palo Alto Networks",),
                             "CSCO": ("Cisco",)}, ("Ivanti", "Citrix")),
    )
    values.update(overrides)
    return Settings(**values)


class EndToEnd(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        nvd_module._PAUSE_BETWEEN_REQUESTS = 0.0
        self.mock_llm = MockLLM()
        self.app = build_app(self.mock_llm)
        self.runner = web.AppRunner(self.app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        port = self.runner.addresses[0][1]
        self.base = f"http://127.0.0.1:{port}"
        self.tmp = tempfile.TemporaryDirectory()
        self.settings = make_settings(self.base, Path(self.tmp.name) / "test.db")
        self.db = Database(self.settings.db_path)
        self.http = HttpClient("test-agent", per_host_interval=0.0, retries=1)
        await self.http.start()
        self.llm = OllamaClient(self.base, "mock", 20, 4096, True)

    async def asyncTearDown(self):
        await self.http.close()
        await self.llm.close()
        self.db.close()
        await self.runner.cleanup()
        self.tmp.cleanup()

    def _by_title(self, fragment: str):
        rows = [a for a in self.db.recent_articles(24 * 30, include_filtered=True) if fragment in a.title]
        self.assertEqual(len(rows), 1, f"expected exactly one article matching {fragment!r}, got {len(rows)}")
        return rows[0]

    # ------------------------------------------------------------------ #
    async def test_collect_cycle(self):
        report = await Pipeline(self.settings, self.db, self.http, self.llm).collect()

        self.assertEqual(report.feeds_ok, 3)
        self.assertEqual(report.feeds_failed, 2)
        self.assertCountEqual(report.failed_names, ["Mock Blocked", "Mock Flaky"])
        self.assertEqual(self.app[HITS]["/feed/flaky"], 2)              # one retry, then give up

        # exact-URL duplicate (tracking parameters) stored once
        self._by_title("Marks & Spencer")
        # ancient item never stored
        self.assertFalse([a for a in self.db.recent_articles(24 * 30, True) if "Ancient" in a.title])

        self.assertEqual(self._by_title("Webinar").posted_feed, FILTERED)
        self.assertEqual(self._by_title("Best laptops").posted_feed, FILTERED)
        self.assertEqual(self._by_title("automotive supplier").posted_feed, PENDING)

        fortinet = self._by_title("Fortinet warns")
        self.assertEqual(fortinet.posted_feed, PENDING)
        self.assertIn("Vulnerability", fortinet.categories)

        # 5 hours old on the very first run: kept for the digest, not posted
        palo = self._by_title("Palo Alto Networks")
        self.assertEqual((palo.posted_feed, palo.skip_reason), (SKIPPED, "first-run backlog"))

        kev = self._by_title("CISA adds CVE-2026-1234")
        self.assertEqual((kev.kind, kev.posted_feed), ("kev", PENDING))

        # NVD: watchlisted vendor is posted, obscure plugin is kept back, CVSS 7.5 never stored
        self.assertEqual(self._by_title("CVE-2026-2001").posted_feed, PENDING)
        plugin = self._by_title("CVE-2026-2002")
        self.assertEqual((plugin.posted_feed, plugin.skip_reason), (SKIPPED, "nvd: vendor not on watchlist"))
        self.assertFalse([a for a in self.db.recent_articles(24 * 30, True) if "CVE-2026-2003" in a.title])

        # failing feeds are remembered
        self.assertEqual({r["url"] for r in self.db.failing_feeds(1)},
                         {f"{self.base}/feed/html", f"{self.base}/feed/flaky"})

        # second cycle: nothing new, and the ETag feed answers 304
        report2 = await Pipeline(self.settings, self.db, self.http, self.llm).collect()
        self.assertEqual(report2.new_articles, 0)
        self.assertEqual(report2.feeds_unchanged, 1)

    async def test_same_cve_coverage_shares_a_cluster(self):
        await Pipeline(self.settings, self.db, self.http, self.llm).collect()
        first = self._by_title("Fortinet warns")
        second = self._by_title("Fortinet Confirms")
        # Second outlet names the same CVE in its teaser and has similar text.
        self.assertEqual(first.cluster_id, second.cluster_id)
        self.assertEqual(second.posted_feed, SKIPPED)
        self.assertTrue(second.skip_reason.startswith("same story as Mock Bleeping"))

    async def test_digest_with_llm(self):
        await Pipeline(self.settings, self.db, self.http, self.llm).collect()
        digest = await DigestBuilder(self.settings, self.db, self.http, self.llm).build()
        titles = [s.primary.title for s in digest.stories]

        self.assertEqual(digest.model, "mock")
        self.assertLessEqual(len(digest.stories), 8)
        self.assertLessEqual(digest.reading_minutes, 5.0)
        self.assertNotIn("Webinar: How to secure your cloud in 2027", titles)
        self.assertFalse([t for t in titles if "laptops" in t])

        # both Fortinet articles are one story, credited to both outlets
        fortinet = [s for s in digest.stories if "FortiWeb" in s.primary.title]
        self.assertEqual(len(fortinet), 1)
        self.assertCountEqual(fortinet[0].sources, ["Mock Bleeping", "Mock Record"])
        self.assertTrue(fortinet[0].llm_generated)
        # the summary came from the fetched article page, not just the RSS teaser
        self.assertIn("unauthenticated attacker", fortinet[0].summary)
        self.assertEqual(self.app[HITS].get("/article/1"), 1)

        # hallucinated CVE/number was rejected twice -> verbatim extract, no invented details
        ms = next(s for s in digest.stories if "Marks & Spencer" in s.primary.title)
        self.assertFalse(ms.llm_generated)
        self.assertNotIn("CVE-2099-9999", ms.summary)
        self.assertNotIn("45,000,000", ms.summary)
        self.assertIn("customer data was stolen", ms.summary)
        retry_prompts = [c for c in self.mock_llm.calls if "previous answer contained details" in c]
        self.assertEqual(len(retry_prompts), 1)

        # market note kept only where the ticker is supported by the article
        palo = next(s for s in digest.stories if "Palo Alto" in s.primary.title)
        self.assertIn("PANW", palo.market_impact)
        self.assertEqual(fortinet[0].market_impact, "")

        # confirmed-exploited items lead the briefing
        self.assertTrue(any(k in titles[0] for k in ("FortiWeb", "CVE-2026-1234")), titles)
        self.assertIn("FortiWeb", digest.overview)

        markdown = digest_markdown(digest)
        self.assertIn("**Why it matters:**", markdown)
        self.assertIn(f"{self.base}/article/1", markdown)

    async def test_digest_without_llm_is_extractive(self):
        self.mock_llm.model_present = False                      # Ollama up, model not pulled
        ok, message = await self.llm.health()
        self.assertFalse(ok)
        self.assertIn("ollama pull mock", message)

        await Pipeline(self.settings, self.db, self.http, self.llm).collect()
        digest = await DigestBuilder(self.settings, self.db, self.http, self.llm).build()
        self.assertEqual(digest.model, "")
        self.assertTrue(digest.stories)
        self.assertTrue(all(not s.llm_generated and s.summary and s.why_it_matters for s in digest.stories))
        self.assertEqual(self.mock_llm.calls, [])
        self.assertIn("stories selected from", digest.overview)
        palo = next(s for s in digest.stories if "Palo Alto" in s.primary.title)
        self.assertIn("Palo Alto Networks (PANW)", palo.market_impact)

    def _record(self, digest):
        self.db.record_digest(digest.date_key, len(digest.stories), digest.model, digest_markdown(digest),
                              article_ids=digest.featured_article_ids)

    async def test_digest_never_repeats_a_story_and_notes_ones_still_developing(self):
        from threatintel.formatting import digest_messages
        from threatintel.mailer import render_email

        await Pipeline(self.settings, self.db, self.http, self.llm).collect()
        first = await DigestBuilder(self.settings, self.db, self.http, self.llm).build()
        first_titles = {s.primary.title for s in first.stories}
        self.assertTrue(any("FortiWeb" in t for t in first_titles))
        self.assertEqual(first.continuing, [])
        self._record(first)

        # A second digest straight afterwards (overlapping window, as on launch day):
        # nothing from the first one may come back.
        second = await DigestBuilder(self.settings, self.db, self.http, self.llm).build()
        self.assertFalse(first_titles & {s.primary.title for s in second.stories})
        self.assertEqual(second.continuing, [])
        self._record(second)

        # Later: one outlet publishes new coverage of the FortiWeb story, plus a brand-new story.
        later = make_settings(self.base, self.settings.db_path,
                              feeds=self.settings.feeds + [FeedSource("Mock Late", f"{self.base}/feed/late.xml", 3)])
        await Pipeline(later, self.db, self.http, self.llm).collect()
        third = await DigestBuilder(later, self.db, self.http, self.llm).build()
        third_titles = [s.primary.title for s in third.stories]

        self.assertEqual(third_titles, ["New ransomware group Nightjar hits three European hospitals"])
        self.assertEqual([c.title for c in third.continuing],
                         ["Fortinet FortiWeb zero-day attacks widen as exploit code circulates"])
        self.assertEqual(third.continuing[0].source, "Mock Late")
        self.assertIn("still developing", third.overview)

        header = digest_messages(third)[0][0]
        self.assertIn("**Still developing**", header.description)
        self.assertIn(f"]({self.base}/article/20)", header.description)
        _, text, html_body = render_email(third, later)
        self.assertIn("Still developing (covered in an earlier digest):", text)
        self.assertIn(f'href="{self.base}/article/20"', html_body)

        # Once noted, that coverage is not noted again the next day either.
        self._record(third)
        fourth = await DigestBuilder(later, self.db, self.http, self.llm).build()
        self.assertEqual((fourth.stories, fourth.continuing), ([], []))
        self.assertIn("No new stories since the previous briefing", fourth.overview)
        self.assertIn("No new stories", digest_messages(fourth)[0][0].description)

    async def test_digests_posted_before_this_feature_also_count(self):
        await Pipeline(self.settings, self.db, self.http, self.llm).collect()
        first = await DigestBuilder(self.settings, self.db, self.http, self.llm).build()
        # What the older version stored: the text only, no list of articles.
        self.db.conn.execute(
            "INSERT INTO digests (date_key, created_at, story_count, model, body) VALUES (?,?,?,?,?)",
            ("manual-old", self.db.conn.execute("SELECT strftime('%Y-%m-%dT%H:%M:%SZ','now')").fetchone()[0],
             len(first.stories), "mock", digest_markdown(first)))
        self.db.conn.commit()
        second = await DigestBuilder(self.settings, self.db, self.http, self.llm).build()
        self.assertFalse({s.primary.title for s in first.stories} & {s.primary.title for s in second.stories})

    async def test_opening_summary_is_capped_at_eight_sentences(self):
        from threatintel.textutil import split_sentences

        self.mock_llm.long_overview = True
        await Pipeline(self.settings, self.db, self.http, self.llm).collect()
        digest = await DigestBuilder(self.settings, self.db, self.http, self.llm).build()
        self.assertEqual(len(split_sentences(digest.overview)), 8)
        self.assertTrue(digest.overview.endswith("eight of the overview is here."))

    async def test_empty_window(self):
        digest = await DigestBuilder(self.settings, self.db, self.http, self.llm).build()
        self.assertEqual(digest.stories, [])

    # ------------------------------------------------------------------ #
    async def test_bot_posts_feed_and_digest_once(self):
        import discord

        from threatintel.bot import ThreatIntelBot

        class FakeChannel(discord.abc.Messageable):
            def __init__(self):
                self.sent: list[list[discord.Embed]] = []
                self.fail_next: Exception | None = None

            async def _get_channel(self):
                return self

            async def send(self, content=None, *, embed=None, embeds=None, **kwargs):
                if self.fail_next is not None:
                    exc, self.fail_next = self.fail_next, None
                    raise exc
                self.sent.append([embed] if embed is not None else list(embeds or []))

        self.db.close()
        bot = ThreatIntelBot(self.settings)
        await bot.http_client.close()
        bot.http_client = HttpClient("test-agent", per_host_interval=0.0, retries=0)
        await bot.http_client.start()
        bot.pipeline.http = bot.http_client
        bot.digest_builder.http = bot.http_client
        news, digest_channel = FakeChannel(), FakeChannel()

        async def fake_channel(channel_id, name):
            return news if channel_id == self.settings.news_channel_id else digest_channel

        bot._channel = fake_channel
        try:
            # digest_time is 00:00, so the first cycle posts the feed and today's digest
            await bot._cycle()
            pending_before = len(news.sent)
            self.assertGreaterEqual(pending_before, 5)
            self.assertEqual(bot.db.pending_count(), 0)
            for (embed,) in news.sent:
                self.assertEqual([f.name for f in embed.fields][:3], ["Source", "Published", "Category"])
                self.assertTrue(embed.url.startswith("http"))
            posted_titles = [m[0].title for m in news.sent]
            self.assertFalse([t for t in posted_titles if "Webinar" in t or "laptops" in t or "Palo Alto" in t])

            self.assertGreaterEqual(len(digest_channel.sent), 1)
            self.assertIn("Daily Cyber Intelligence Brief", digest_channel.sent[0][0].title)
            digest_messages_first = len(digest_channel.sent)

            # next cycle the same day: no reposts, no second digest
            await bot._cycle()
            self.assertEqual(len(news.sent), pending_before)
            self.assertEqual(len(digest_channel.sent), digest_messages_first)
            self.assertEqual(bot.db.stats()["posted24"], pending_before)
            self.assertTrue(bot.db.digest_exists(__import__("datetime").datetime.now(
                self.settings.timezone).strftime("%Y-%m-%d")))
        finally:
            await bot.http_client.close()
            await bot.llm.close()
            bot.db.close()
            self.db = Database(self.settings.db_path)

    async def test_one_shot_mode_survives_a_fresh_runner(self):
        """GitHub Actions mode: each run is a new process on an empty machine that
        gets back only the single database file saved by the previous run."""
        import shutil

        import discord

        from threatintel.bot import ThreatIntelBot
        from threatintel.digest import digest_is_due

        class FakeChannel(discord.abc.Messageable):
            def __init__(self):
                self.sent = []

            async def _get_channel(self):
                return self

            async def send(self, content=None, *, embed=None, embeds=None, **kwargs):
                self.sent.append([embed] if embed is not None else list(embeds or []))

        news, digest_channel = FakeChannel(), FakeChannel()

        async def one_run(db_path: Path, feed: bool, digest: str) -> bool:
            settings = make_settings(self.base, db_path)
            bot = ThreatIntelBot(settings, start_scheduler=False)
            await bot.http_client.close()
            bot.http_client = HttpClient("test-agent", per_host_interval=0.0, retries=0)
            bot.pipeline.http = bot.digest_builder.http = bot.http_client

            async def fake_channel(channel_id, name):
                return news if channel_id == settings.news_channel_id else digest_channel

            bot._channel = fake_channel
            try:
                self.assertIsNone(bot._scheduler_task)
                return await bot.run_once(feed=feed, digest=digest)
            finally:
                await bot.http_client.close()
                await bot.llm.close()
                bot.db.close()

        def next_runner(previous: Path) -> Path:
            fresh = Path(tempfile.mkdtemp(dir=self.tmp.name)) / "threatintel.db"
            shutil.copy(previous, fresh)                # only the .db file travels, as in CI
            return fresh

        self.db.close()
        run1 = Path(tempfile.mkdtemp(dir=self.tmp.name)) / "threatintel.db"

        # run 1: feed only (the digest is due because digest_time is 00:00, but is skipped)
        self.assertTrue(await one_run(run1, feed=True, digest="skip"))
        posted = len(news.sent)
        self.assertGreaterEqual(posted, 5)
        self.assertEqual(digest_channel.sent, [])
        probe = Database(run1)
        self.assertTrue(digest_is_due(make_settings(self.base, run1), probe))
        probe.close()

        # run 2 on a "new machine": digest only; nothing is posted to the feed twice
        run2 = next_runner(run1)
        self.assertTrue(await one_run(run2, feed=False, digest="auto"))
        self.assertEqual(len(news.sent), posted)
        digest_messages_sent = len(digest_channel.sent)
        self.assertGreaterEqual(digest_messages_sent, 1)

        # run 3: a normal full cycle later the same day posts nothing new at all
        run3 = next_runner(run2)
        self.assertTrue(await one_run(run3, feed=True, digest="auto"))
        self.assertEqual(len(news.sent), posted)
        self.assertEqual(len(digest_channel.sent), digest_messages_sent)

        # run 4: a manually forced digest is posted and does not count as the daily one
        run4 = next_runner(run3)
        self.assertTrue(await one_run(run4, feed=False, digest="force"))
        self.assertGreater(len(digest_channel.sent), digest_messages_sent)
        self.db = Database(self.settings.db_path)

    async def test_digest_is_emailed_once_per_subscriber_with_retry(self):
        import smtplib
        from unittest import mock

        import discord

        from threatintel.bot import ThreatIntelBot

        class FakeChannel(discord.abc.Messageable):
            async def _get_channel(self):
                return self

            async def send(self, content=None, **kwargs):
                pass

        class FakeSMTP:
            sent: list = []
            fail_after: int | None = 1               # the connection drops after the first message

            def __init__(self, host, port, timeout=30): pass
            def ehlo(self): pass
            def starttls(self, context=None): pass
            def login(self, user, password): pass
            def quit(self): pass

            def send_message(self, msg):
                if FakeSMTP.fail_after is not None and len(FakeSMTP.sent) >= FakeSMTP.fail_after:
                    raise smtplib.SMTPServerDisconnected("connection lost")
                if "refused" in msg["To"]:
                    raise smtplib.SMTPRecipientsRefused({msg["To"]: (550, b"no such user")})
                FakeSMTP.sent.append(msg)

        self.db.close()
        settings = make_settings(
            self.base, self.settings.db_path, smtp_username="digest@example.org", smtp_password="app-password",
            subscribers_csv_url=f"{self.base}/subscribers.csv", subscribe_form_url="https://forms.example/signup",
            email_pause_seconds=0.0,
            digest_max_stories=3,        # leaves fresh stories for the forced digests below: none repeats
        )

        async def one_run(**kwargs) -> ThreatIntelBot:
            bot = ThreatIntelBot(settings, start_scheduler=False)
            await bot.http_client.close()
            bot.http_client = HttpClient("test-agent", per_host_interval=0.0, retries=0)
            bot.pipeline.http = bot.digest_builder.http = bot.http_client

            async def fake_channel(channel_id, name):
                return FakeChannel()

            bot._channel = fake_channel
            try:
                with mock.patch.object(smtplib, "SMTP", FakeSMTP):
                    await bot.run_once(**kwargs)
            finally:
                await bot.http_client.close()
                await bot.llm.close()
                bot.db.close()
            return bot

        try:
            # run 1: scheduled digest posts; emailing starts but the connection drops after one message
            await one_run(feed=True, digest="auto")
            self.assertEqual(len(FakeSMTP.sent), 1)

            # run 2 (a later feed-only cycle): the rest get it, nobody gets it twice
            FakeSMTP.fail_after = None
            await one_run(feed=True, digest="skip")
            recipients = [m["To"] for m in FakeSMTP.sent]
            # bob unsubscribed, "not-an-email" was ignored, dave's address was refused by the server
            self.assertEqual(sorted(recipients), ["alice@example.org", "carol@example.org"])
            body = FakeSMTP.sent[1].get_body(preferencelist=("plain",)).get_content()
            self.assertIn("DAILY CYBER INTELLIGENCE BRIEF", body)
            self.assertIn("Why it matters:", body)
            self.assertIn("https://forms.example/signup", body)

            # run 3: nothing pending, nothing sent
            await one_run(feed=True, digest="auto")
            self.assertEqual(len(FakeSMTP.sent), 2)

            # a forced digest is not emailed unless asked for
            await one_run(feed=False, digest="force")
            self.assertEqual(len(FakeSMTP.sent), 2)
            await one_run(feed=False, digest="force", email_forced=True)
            self.assertEqual(len(FakeSMTP.sent), 4)

            # the database is public in the GitHub set-up: it must hold no addresses
            raw = settings.db_path.read_bytes().lower()
            for fragment in (b"alice@", b"carol@", b"bob@", b"dave@", b"example.org", b"subscribers.csv",
                             b"app-password"):
                self.assertNotIn(fragment, raw, fragment)
        finally:
            self.db = Database(settings.db_path)

    async def test_unpublished_sheet_is_reported_and_retried(self):
        from threatintel.mailer import SubscriberListError, fetch_subscribers

        settings = make_settings(self.base, self.settings.db_path, smtp_username="d@example.org",
                                 smtp_password="x", subscribers_csv_url=f"{self.base}/subscribers-private")
        with self.assertRaises(SubscriberListError) as caught:
            await fetch_subscribers(self.http, settings)
        self.assertIn("Publish to web", str(caught.exception))
        self.assertNotIn(self.base, str(caught.exception))          # the link itself is never echoed

    async def test_bot_keeps_queue_when_discord_fails(self):
        import discord

        from threatintel.bot import ThreatIntelBot

        class Resp:
            status, reason = 503, "Service Unavailable"

        class FlakyChannel(discord.abc.Messageable):
            def __init__(self):
                self.sent, self.calls = [], 0

            async def _get_channel(self):
                return self

            async def send(self, content=None, *, embed=None, embeds=None, **kwargs):
                self.calls += 1
                if self.calls == 2:
                    raise discord.HTTPException(Resp(), "upstream error")
                self.sent.append(embed or embeds)

        self.db.close()
        settings = make_settings(self.base, self.settings.db_path, digest_time=dtime(23, 59))
        bot = ThreatIntelBot(settings)
        await bot.http_client.close()
        bot.http_client = HttpClient("test-agent", per_host_interval=0.0, retries=0)
        await bot.http_client.start()
        bot.pipeline.http = bot.http_client
        channel = FlakyChannel()

        async def fake_channel(channel_id, name):
            return channel

        bot._channel = fake_channel
        try:
            await bot.pipeline.collect()
            queued = bot.db.pending_count()
            await bot._post_pending()
            self.assertEqual(len(channel.sent), 1)                 # stopped at the failure
            self.assertEqual(bot.db.pending_count(), queued - 1)   # nothing lost
            await bot._post_pending()                              # next cycle resumes
            self.assertEqual(bot.db.pending_count(), 0)
            self.assertEqual(len(channel.sent), queued)
        finally:
            await bot.http_client.close()
            await bot.llm.close()
            bot.db.close()
            self.db = Database(settings.db_path)


if __name__ == "__main__":
    unittest.main()
