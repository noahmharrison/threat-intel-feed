"""Unit tests for the pure-logic parts. Run:  python -m unittest discover -s tests -v"""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from threatintel.classify import classify, valid_categories            # noqa: E402
from threatintel.config import FeedSource, Watchlist, load_feeds, load_watchlist, ROOT  # noqa: E402
from threatintel.dedupe import (BORDERLINE_LOW, DIGEST_THRESHOLD, FEED_THRESHOLD,  # noqa: E402
                                StoryIndex, tokenize)
from threatintel.digest import grounding_problems                       # noqa: E402
from threatintel.extract import extract_main_text                       # noqa: E402
from threatintel.formatting import digest_markdown, digest_messages, feed_embed  # noqa: E402
from threatintel.llm import parse_json_object                           # noqa: E402
from threatintel.market import WatchlistMatcher                         # noqa: E402
from threatintel.models import Article, Digest, Story                   # noqa: E402
from threatintel.ranking import score_article, story_score              # noqa: E402
from threatintel.sources.kev import parse_kev                           # noqa: E402
from threatintel.sources.nvd import parse_nvd                           # noqa: E402
from threatintel.sources.rss import parse_feed                          # noqa: E402
from threatintel.textutil import (canonical_url, extract_cves, first_sentences,  # noqa: E402
                                  split_sentences, strip_html, truncate, url_hash)

NOW = datetime.now(timezone.utc)


def art(title: str, summary: str = "", source: str = "Src", weight: int = 2, minutes: int = 10, **kw) -> Article:
    return Article(url=f"https://example.test/{abs(hash((title, source)))}", title=title, source=source,
                   source_weight=weight, published_at=NOW - timedelta(minutes=minutes), summary=summary, **kw)


class TextUtilTests(unittest.TestCase):
    def test_canonical_url_strips_tracking(self):
        a = canonical_url("https://www.Example.com/news/story/?utm_source=rss&utm_medium=x&id=7#top")
        b = canonical_url("https://example.com/news/story?id=7")
        self.assertEqual(a, b)
        self.assertEqual(url_hash("https://example.com/a?fbclid=1"), url_hash("https://example.com/a/"))

    def test_strip_html(self):
        self.assertEqual(strip_html("<p>Hello &amp; <b>world</b></p><script>x()</script>"), "Hello & world")

    def test_sentences_and_truncate(self):
        text = "The U.S. agency issued a warning. Admins should patch now! Is it exploited? Yes."
        self.assertEqual(len(split_sentences(text)), 4)
        self.assertLessEqual(len(truncate("word " * 100, 50)), 50)
        self.assertTrue(first_sentences("Short. " + "This is a long enough sentence to keep around. " * 5, 2))

    def test_cves(self):
        self.assertEqual(extract_cves("fix for cve-2026-1234 and CVE-2026-99999"), {"CVE-2026-1234", "CVE-2026-99999"})


class ClassifyTests(unittest.TestCase):
    CASES = [
        ("Fortinet warns of new FortiWeb zero-day exploited in attacks", "Vulnerability"),
        ("Ivanti patches critical Endpoint Manager flaw allowing remote code execution", "Vulnerability"),
        ("Retailer confirms data breach affecting 2 million customers", "Breach"),
        ("Akira ransomware gang targets SonicWall VPN accounts", "Threat Actor"),
        ("New infostealer malware spreads through malicious npm packages", "Malware"),
        ("Palo Alto Networks to acquire identity security firm for $2.1 billion", "Industry News"),
        ("Security vendor shares fall 12% after earnings miss and weak guidance", "Market Impact"),
        ("Researchers find prompt injection flaw in popular AI coding assistant", "AI"),
        ("Signal adds post-quantum encryption to its messaging protocol", "Technology"),
        ("Two men arrested and charged over phishing-as-a-service operation", "Policy & Law"),
    ]

    def test_categories(self):
        for title, expected in self.CASES:
            with self.subTest(title=title):
                self.assertIn(expected, classify(title).categories)

    def test_promotional_items_are_excluded(self):
        self.assertTrue(classify("Webinar: How to secure your cloud in 2027").excluded)
        self.assertTrue(classify("Deals: get this VPN lifetime subscription for 70% off").excluded)

    def test_strict_filter(self):
        self.assertTrue(classify("Best laptops for students this year", "Thin and light picks.", strict=True).excluded)
        self.assertFalse(classify("Hackers leak data stolen from automotive supplier", strict=True).excluded)
        # the same vague item is kept for a dedicated security source
        self.assertFalse(classify("Best laptops for students this year", strict=False).excluded)

    def test_valid_categories(self):
        self.assertEqual(valid_categories(["ai", "Nonsense", "vulnerability", "Breach"]), ["AI", "Vulnerability"])


class DedupeTests(unittest.TestCase):
    SAME = [
        ("Fortinet warns of new FortiWeb zero-day exploited in attacks",
         "Fortinet has released security updates to fix a FortiWeb zero-day exploited in the wild.",
         "Fortinet Confirms Active Exploitation of FortiWeb Vulnerability",
         "Fortinet confirmed that a critical flaw in its FortiWeb web application firewall is being exploited."),
        ("Microsoft December 2026 Patch Tuesday fixes 3 zero-days, 72 flaws",
         "Today is Microsoft's December 2026 Patch Tuesday, which includes security updates for 72 flaws.",
         "Microsoft Patches 72 Vulnerabilities, Including Three Zero-Days Under Attack",
         "Microsoft on Tuesday shipped fixes for 72 security vulnerabilities, including three zero-days."),
        ("Palo Alto Networks to acquire identity security firm for $2.1 billion",
         "Palo Alto Networks announced it will acquire an identity security company for $2.1 billion.",
         "Palo Alto Networks buys identity startup in $2.1B deal",
         "Palo Alto Networks is buying an identity security startup for $2.1 billion, the company said."),
    ]
    DIFFERENT = [
        ("Fortinet warns of new FortiWeb zero-day exploited in attacks", "",
         "Fortinet fixes critical FortiSIEM command injection flaw", ""),
        ("Ransomware attack disrupts operations at Ohio hospital system", "",
         "Ransomware gang claims attack on Texas school district", ""),
        ("Google patches Chrome zero-day exploited in the wild", "",
         "Apple patches iOS zero-day exploited in targeted attacks", ""),
        ("CrowdStrike reports third-quarter earnings, raises guidance", "",
         "CrowdStrike to acquire AI security startup", ""),
    ]
    BACKGROUND = [
        "Police dismantle phishing-as-a-service platform used against banks",
        "New Android banking trojan abuses accessibility services",
        "Okta introduces new identity threat protection features",
        "EU regulators fine social media firm over data protection failures",
        "Hackers abuse OAuth apps to hijack Microsoft 365 accounts",
        "Open-source maintainers warn of npm supply chain attack",
        "VMware fixes ESXi sandbox escape bugs",
        "Botnet of compromised routers powers record DDoS attack",
        "Kaspersky uncovers new spyware targeting iPhones",
        "WordPress plugin vulnerability exposes 200,000 sites to takeover",
        "SonicWall urges admins to patch SSL VPN flaw",
        "Malicious PyPI packages steal cloud credentials",
        "Oracle patches E-Business Suite zero-day used in data theft attacks",
        "Critical flaw in SAP NetWeaver exploited to deploy web shells",
        "Zero-day vulnerability in popular file transfer tool exploited in attacks",
        "Critical vulnerability in network appliance actively exploited",
    ]

    def _index(self) -> StoryIndex:
        docs = [art(t) for t in self.BACKGROUND]
        for t1, s1, t2, s2 in self.SAME + self.DIFFERENT:
            docs += [art(t1, s1, "A"), art(t2, s2, "B")]
        return StoryIndex(docs)

    def test_same_story_pairs_group_in_digest(self):
        index = self._index()
        for t1, s1, t2, s2 in self.SAME:
            with self.subTest(pair=t1):
                self.assertGreaterEqual(index.similarity(art(t1, s1, "A"), art(t2, s2, "B")), DIGEST_THRESHOLD)

    def test_different_stories_stay_apart(self):
        index = self._index()
        for t1, s1, t2, s2 in self.DIFFERENT:
            with self.subTest(pair=t1):
                self.assertLess(index.similarity(art(t1, s1, "A"), art(t2, s2, "B")), DIGEST_THRESHOLD)

    def test_shared_cve_in_headlines_is_decisive(self):
        index = self._index()
        a = art("CISA orders agencies to patch actively exploited Citrix NetScaler bug CVE-2026-1234")
        b = art("Citrix NetScaler flaw CVE-2026-1234 added to CISA KEV after attacks")
        self.assertGreaterEqual(index.similarity(a, b), FEED_THRESHOLD)

    def test_roundups_do_not_merge_on_shared_cve(self):
        index = self._index()
        many = " ".join(f"CVE-2026-{1000 + i}" for i in range(12))
        a = art("Microsoft Patch Tuesday fixes 72 flaws", f"Fixed this month: {many}")
        b = art("Exploit released for Windows kernel bug", "The bug is CVE-2026-1003 and affects Windows 11.")
        self.assertLess(index.similarity(a, b), FEED_THRESHOLD)

    def test_best_match_and_thresholds_ordered(self):
        self.assertLess(BORDERLINE_LOW, DIGEST_THRESHOLD)
        self.assertLess(DIGEST_THRESHOLD, FEED_THRESHOLD)
        index = self._index()
        probe = art("Palo Alto Networks is buying an identity security startup for $2.1 billion")
        match, score = index.best_match(probe)
        self.assertIn("Palo Alto", match.title)
        self.assertGreater(score, DIGEST_THRESHOLD)

    def test_rare_shared_names(self):
        index = self._index()
        a = art("Salt Typhoon hackers breached another US telecom, officials say")
        b = art("China-linked Salt Typhoon compromised additional U.S. telecommunications provider")
        index.add(a), index.add(b)
        self.assertGreaterEqual(index.shared_rare_title_tokens(a, b), 2)

    def test_tokenize_stems(self):
        self.assertEqual(tokenize("exploited exploitation exploits"), ["exploit"] * 3)


class RankingTests(unittest.TestCase):
    def test_exploited_zero_day_outranks_product_launch(self):
        urgent = art("Fortinet warns of FortiWeb zero-day exploited in attacks", weight=3, categories=["Vulnerability"])
        mild = art("Vendor launches new dashboard feature", weight=2, categories=["Technology"])
        self.assertGreater(score_article(urgent), score_article(mild) + 4)

    def test_kev_boost_and_coverage_bonus(self):
        kev = art("CISA adds CVE-2026-1234 to Known Exploited Vulnerabilities", weight=3, kind="kev",
                  categories=["Vulnerability"])
        nvd = art("CVE-2026-2002 (CVSS 9.1): SQL injection in plugin", kind="nvd", categories=["Vulnerability"])
        self.assertGreater(score_article(kev), score_article(nvd) + 4)
        a, b = art("x", source="A"), art("y", source="B")
        a.score, b.score = 5.0, 4.0
        self.assertEqual(story_score([a, b]), 6.5)

    def test_fresh_beats_stale(self):
        fresh = art("Company discloses data breach", minutes=5, categories=["Breach"])
        stale = art("Company discloses data breach", minutes=60 * 23, categories=["Breach"])
        self.assertGreater(score_article(fresh), score_article(stale))


class GroundingTests(unittest.TestCase):
    SOURCE = "Fortinet patched CVE-2026-1111, which affected about 12,000 devices. CrowdStrike reported it."

    def test_grounded_text_passes(self):
        out = "Fortinet fixed CVE-2026-1111 on roughly 12000 devices; the bug allowed remote code execution (RCE)."
        self.assertEqual(grounding_problems(out, self.SOURCE, {"FTNT"}, {"FTNT", "CRWD", "ZS"}), [])

    def test_invented_details_are_caught(self):
        out = "Attackers used CVE-2026-2222 against 48,000 devices, hitting Zscaler (ZS) and NASDAQ: PANW."
        problems = " ".join(grounding_problems(out, self.SOURCE, {"FTNT"}, {"FTNT", "CRWD", "ZS"}))
        self.assertIn("CVE-2026-2222", problems)
        self.assertIn("48000", problems)
        self.assertIn("ZS", problems)
        self.assertIn("PANW", problems)

    def test_years_are_tolerated(self):
        self.assertEqual(grounding_problems("Disclosed in 2026.", "No year here."), [])


class ParserTests(unittest.TestCase):
    def test_rss_and_atom(self):
        src = FeedSource("Mock", "https://example.test/feed", 3)
        rss = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
        <item><title>Breach &amp; response</title><link>https://example.test/a?utm_source=x</link>
        <pubDate>Tue, 01 Dec 2026 10:00:00 GMT</pubDate><description><![CDATA[<p>Body <b>text</b></p>]]></description></item>
        <item><title>No link</title></item></channel></rss>"""
        articles, seen = parse_feed(rss, src)
        self.assertEqual((len(articles), seen), (1, 2))
        self.assertEqual(articles[0].title, "Breach & response")
        self.assertEqual(articles[0].summary, "Body text")
        self.assertEqual(articles[0].published_at, datetime(2026, 12, 1, 10, tzinfo=timezone.utc))
        self.assertEqual(articles[0].source_weight, 3)

        atom = b"""<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>t</title>
        <entry><title>Atom item</title><link rel="alternate" href="https://example.test/b"/>
        <updated>2026-12-01T11:30:00Z</updated><summary>Sum</summary>
        <content type="html">&lt;p&gt;Longer body content here for the entry.&lt;/p&gt;</content></entry></feed>"""
        articles, _ = parse_feed(atom, src)
        self.assertEqual(articles[0].url, "https://example.test/b")
        self.assertIn("Longer body", articles[0].content)

    def test_html_instead_of_feed_is_an_error(self):
        with self.assertRaises(ValueError):
            parse_feed(b"<html><body><h1>Just a moment...</h1><p>unclosed", FeedSource("x", "https://e.test"))

    def test_kev(self):
        body = ('{"vulnerabilities":[{"cveID":"CVE-2026-1234","vendorProject":"Citrix","product":"NetScaler",'
                '"vulnerabilityName":"Citrix NetScaler Buffer Overflow","dateAdded":"%s","shortDescription":"Desc.",'
                '"requiredAction":"Patch.","dueDate":"2026-12-24","knownRansomwareCampaignUse":"Known"},'
                '{"cveID":"CVE-2020-1","dateAdded":"2020-01-01"}]}' % NOW.strftime("%Y-%m-%d")).encode()
        items = parse_kev(body, NOW)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].kind, "kev")
        self.assertIn("ransomware", items[0].summary)
        self.assertIn("CVE-2026-1234", items[0].url)

    def test_nvd(self):
        body = (b'{"vulnerabilities":[{"cve":{"id":"CVE-2026-2001","published":"2026-12-01T08:00:00.000",'
                b'"descriptions":[{"lang":"en","value":"Cisco ISE command execution."}],'
                b'"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8}}]}}},'
                b'{"cve":{"id":"CVE-2026-2003","published":"2026-12-01T08:00:00.000",'
                b'"descriptions":[{"lang":"en","value":"Low."}],"metrics":{"cvssMetricV40":[{"cvssData":{"baseScore":7.5}}]}}}]}')
        items = parse_nvd(body, 9.0, NOW + timedelta(days=400))
        self.assertEqual([round(s, 1) for s, _ in items], [9.8])
        self.assertTrue(items[0][1].title.startswith("CVE-2026-2001 (CVSS 9.8)"))

    def test_llm_json_parsing(self):
        self.assertEqual(parse_json_object('{"a": 1}'), {"a": 1})
        self.assertEqual(parse_json_object('<think>hmm {x}</think>Sure!\n```json\n{"a": "b}c"}\n```'), {"a": "b}c"})
        self.assertIsNone(parse_json_object("no json here"))

    def test_article_extraction(self):
        html = ("<html><body><nav><p>Menu items that are long enough to look like a paragraph of text</p></nav>"
                "<article>" + "".join(f"<p>Paragraph {i} of the real article body with enough words in it.</p>"
                                       for i in range(12)) + "</article><footer><p>Footer text that should not "
                "be part of the article at all, ever.</p></footer></body></html>")
        text = extract_main_text(html)
        self.assertIn("Paragraph 11", text)
        self.assertNotIn("Menu items", text)
        self.assertNotIn("Footer text", text)
        self.assertEqual(extract_main_text("<html><body><p>Verify you are human</p></body></html>"), "")


class MarketTests(unittest.TestCase):
    def test_watchlist_matching_is_case_sensitive_and_whole_word(self):
        matcher = WatchlistMatcher(Watchlist({"AAPL": ("Apple",), "FTNT": ("Fortinet", "FortiWeb")}, ("Ivanti",)))
        self.assertEqual(matcher.tickers("Fortinet and FortiWeb, then Apple"), ["FTNT", "AAPL"])
        self.assertEqual(matcher.tickers("an apple a day; Snapple; Applesauce"), [])
        hits = matcher.find("Ivanti patched it")
        self.assertEqual((hits[0].ticker, hits[0].name), ("", "Ivanti"))

    def test_shipped_config_files_load(self):
        feeds, kev, nvd = load_feeds(ROOT / "config" / "feeds.yaml")
        self.assertGreater(len(feeds), 30)
        self.assertEqual(len({f.url for f in feeds}), len(feeds))
        self.assertTrue(all(f.url.startswith("https://") for f in feeds))
        self.assertTrue(kev.enabled and nvd.enabled)
        watch = load_watchlist(ROOT / "config" / "watchlist.yaml")
        self.assertIn("CRWD", watch.companies)
        self.assertIn("Ivanti", watch.private)


class FormattingTests(unittest.TestCase):
    def _digest(self, n: int, long: bool) -> Digest:
        filler = "word " * (400 if long else 40)
        stories = []
        for i in range(n):
            primary = art(("Very long headline " * 30) if long else f"Headline {i}", source="Primary",
                          categories=["Vulnerability", "AI"])
            related = [art("Other", source=f"Outlet {k}") for k in range(6 if long else 1)]
            stories.append(Story(primary=primary, related=related, summary=filler, why_it_matters=filler,
                                 market_impact=filler if i % 2 else "", llm_generated=bool(i % 2)))
        return Digest("Thursday, December 3, 2026", "2026-12-03", filler, stories, 120, 30, "mock", 4.2)

    def test_feed_embed_fields_and_limits(self):
        article = art("T" * 400, source="BleepingComputer", categories=["Vulnerability"])
        embed = feed_embed(article)
        self.assertLessEqual(len(embed.title), 256)
        self.assertEqual(embed.url, article.url)
        names = [f.name for f in embed.fields]
        self.assertEqual(names, ["Source", "Published", "Category", "Link"])
        self.assertIn(f"<t:{int(article.published_at.timestamp())}:f>", embed.fields[1].value)
        self.assertIn("Vulnerability", embed.fields[2].value)

    def test_digest_messages_respect_discord_limits(self):
        for n, long in ((8, False), (8, True), (12, True), (1, False)):
            with self.subTest(n=n, long=long):
                messages = digest_messages(self._digest(n, long))
                total_embeds = sum(len(m) for m in messages)
                self.assertEqual(total_embeds, n + 2)            # header + stories + closing note
                for message in messages:
                    self.assertLessEqual(len(message), 10)
                    self.assertLessEqual(sum(len(e) for e in message), 6000)
                    for embed in message:
                        self.assertLessEqual(len(embed.title or ""), 256)
                        self.assertLessEqual(len(embed.description or ""), 4096)
                        for f in embed.fields:
                            self.assertLessEqual(len(f.value), 1024)

    def test_story_embed_contains_required_parts(self):
        digest = self._digest(2, False)
        story_embed = digest_messages(digest)[0][2]              # header, story 1, story 2
        self.assertTrue(story_embed.title.startswith("2. "))
        self.assertEqual(story_embed.url, digest.stories[1].primary.url)
        names = [f.name for f in story_embed.fields]
        self.assertEqual(names, ["Why it matters", "Potential market impact", "Source"])
        self.assertIn("[Primary](", story_embed.fields[2].value)
        self.assertIn("also covered by", story_embed.fields[2].value)

    def test_empty_digest_and_markdown(self):
        empty = Digest("Thursday, December 3, 2026", "2026-12-03", "", [], 0, 0, "")
        self.assertEqual(len(digest_messages(empty)), 1)
        text = digest_markdown(self._digest(3, False))
        self.assertIn("## 3. Headline 2", text)
        self.assertIn("**URL:** https://example.test/", text)


class MailerTests(unittest.TestCase):
    def test_latest_action_wins_and_bad_rows_are_ignored(self):
        from threatintel.mailer import parse_subscribers

        body = ("Timestamp,Email Address,What would you like to do?\n"
                "1,Alice@Example.org,Subscribe\n"
                "2,bob@example.org,Subscribe\n"
                "3,not-an-email,Subscribe\n"
                "4,bob@example.org,Unsubscribe me please\n"
                "5,carol@example.org,Subscribe\n"
                "6,alice@example.org,Subscribe\n"
                "7,carol@example.org,UNSUBSCRIBE\n"
                "8,carol@example.org,Subscribe\n").encode()
        self.assertEqual(parse_subscribers(body), ["alice@example.org", "carol@example.org"])

    def test_other_sheet_shapes(self):
        from threatintel.mailer import parse_subscribers

        # no header row at all, address in the second column
        self.assertEqual(parse_subscribers(b"x,one@example.org\ny,two@example.org\n"),
                         ["one@example.org", "two@example.org"])
        # a question whose title mentions unsubscribe must not unsubscribe everyone
        body = b"\xef\xbb\xbfEmail,Subscribe or unsubscribe?\na@example.org,Subscribe\n"
        self.assertEqual(parse_subscribers(body), ["a@example.org"])
        self.assertEqual(parse_subscribers(b""), [])
        self.assertEqual(parse_subscribers(b"Name,Colour\nx,red\n"), [])

    def _settings(self, **kw):
        from types import SimpleNamespace

        base = dict(smtp_host="smtp.test", smtp_port=587, smtp_username="digest@example.org", smtp_password="pw",
                    email_from_name="Threat Intel Daily Digest", subscribe_form_url="https://forms.example/f?a=1&b=2",
                    email_footer_note="", email_pause_seconds=0.0)
        base.update(kw)
        return SimpleNamespace(**base)

    def test_render_contains_every_required_part_and_escapes_html(self):
        from threatintel.mailer import render_email

        primary = art("Vendor <script>alert(1)</script> patches flaw", source="Outlet & Co", categories=["Vulnerability"])
        story = Story(primary=primary, related=[art("x", source="Second")], summary="Summary with <b>tags</b>.",
                      why_it_matters="Because & so.", market_impact="Possible impact.", llm_generated=True)
        digest = Digest("Thursday, December 3, 2026", "2026-12-03", "Overview text.", [story], 100, 20, "mock", 2.0)
        subject, text, html_body = render_email(digest, self._settings())

        self.assertIn("December 3, 2026", subject)
        for needle in (primary.url, "Outlet & Co", "Summary with <b>tags</b>.", "Why it matters: Because & so.",
                       "Potential market impact: Possible impact.", "also covered by Second",
                       "https://forms.example/f?a=1&b=2", "not investment advice"):
            self.assertIn(needle, text)
        self.assertNotIn("<script>", html_body)
        self.assertIn("&lt;script&gt;", html_body)
        self.assertIn("&lt;b&gt;tags&lt;/b&gt;", html_body)
        self.assertIn('href="https://forms.example/f?a=1&amp;b=2"', html_body)
        self.assertIn(f'href="{primary.url}"', html_body)
        self.assertIn("choose Unsubscribe", html_body)

    def test_send_all_one_message_each_and_stops_cleanly_on_failure(self):
        import smtplib

        from threatintel.mailer import check_login, recipient_key, send_all

        class FakeSMTP:
            sent, fail_after = [], None

            def __init__(self, host, port, timeout=30):
                self.host = host

            def ehlo(self): pass
            def starttls(self, context=None): pass
            def quit(self): pass

            def login(self, user, password):
                if password == "wrong":
                    raise smtplib.SMTPAuthenticationError(535, b"bad credentials")

            def send_message(self, msg):
                if FakeSMTP.fail_after is not None and len(FakeSMTP.sent) >= FakeSMTP.fail_after:
                    raise smtplib.SMTPServerDisconnected("connection lost")
                if "refused" in msg["To"]:
                    raise smtplib.SMTPRecipientsRefused({msg["To"]: (550, b"no such user")})
                FakeSMTP.sent.append(msg)

        settings = self._settings()
        people = ["a@example.org", "b@refused.example", "c@example.org"]
        outcome = send_all(settings, "Subj", "text", "<p>html</p>", people, smtp_factory=FakeSMTP)
        self.assertEqual((outcome.sent, outcome.rejected, outcome.error),
                         (["a@example.org", "c@example.org"], ["b@refused.example"], ""))
        first = FakeSMTP.sent[0]
        self.assertEqual(first["To"], "a@example.org")                 # one recipient per message
        self.assertIn("digest@example.org", first["From"])
        self.assertEqual(first["List-Unsubscribe"], "<https://forms.example/f?a=1&b=2>")
        self.assertEqual(first.get_content_type(), "multipart/alternative")

        FakeSMTP.sent, FakeSMTP.fail_after = [], 1
        outcome = send_all(settings, "Subj", "text", "<p>html</p>", people, smtp_factory=FakeSMTP)
        self.assertEqual(outcome.sent, ["a@example.org"])
        self.assertIn("SMTPServerDisconnected", outcome.error)

        ok, message = check_login(self._settings(smtp_password="wrong"), smtp_factory=FakeSMTP)
        self.assertFalse(ok)
        self.assertIn("app password", message)

        key = recipient_key(settings, "A@Example.org ")
        self.assertEqual(key, recipient_key(settings, "a@example.org"))
        self.assertNotEqual(key, recipient_key(self._settings(smtp_password="other"), "a@example.org"))
        self.assertNotIn("example", key)


if __name__ == "__main__":
    unittest.main()
