"""Local stand-ins for the internet and for Ollama, so the whole pipeline can
be exercised offline. All headlines and article bodies here are INVENTED test
data, not real news."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

from aiohttp import web

# Real articles run to several hundred words; pad the fixtures to a realistic length.
_PADDING = (
    " The organisation said its investigation is continuing and that it will share further details when "
    "they are confirmed. Security teams were told to monitor for unusual activity and to follow the "
    "published guidance. Independent experts said the incident reflects a wider pattern seen across the "
    "sector this year. Further technical details are expected to be published once customers have had "
    "time to apply the recommended measures."
)

ARTICLES = {
    "1": (
        "Fortinet warns of new FortiWeb zero-day exploited in attacks",
        "Fortinet has released security updates for a FortiWeb zero-day vulnerability that attackers are "
        "exploiting in the wild. The flaw, tracked as CVE-2026-1111, allows an unauthenticated attacker to "
        "run commands on the web application firewall. Fortinet said it observed exploitation against a "
        "limited number of customers. Administrators are advised to upgrade to FortiWeb 8.0.3 or later and "
        "to review logs for unexpected administrator accounts. The company credited an external researcher "
        "with the report.",
    ),
    "2": (
        "Marks & Spencer confirms customer data stolen in ransomware attack",
        "British retailer Marks & Spencer confirmed that customer data was stolen in a ransomware attack "
        "that disrupted online orders. The company said the stolen data includes names, addresses and order "
        "histories but not payment card details. Online ordering has been suspended while systems are "
        "restored. The retailer has notified the Information Commissioner's Office and is contacting "
        "affected customers.",
    ),
    "4": (
        "Palo Alto Networks to acquire identity security firm for $2.1 billion",
        "Palo Alto Networks announced an agreement to acquire an identity security company for $2.1 billion "
        "in cash and stock. The deal is expected to close in the second half of the fiscal year, subject to "
        "regulatory approval. Palo Alto Networks said the acquisition extends its platform into identity "
        "threat detection. Analysts noted continued consolidation among large security vendors.",
    ),
    "7": (
        "Researchers find prompt injection flaw in popular AI coding assistant",
        "Security researchers disclosed a prompt injection flaw in a widely used AI coding assistant that "
        "lets a malicious repository file trigger unintended commands. The researchers demonstrated data "
        "exfiltration from a developer workstation in a proof of concept. The vendor released a fix that "
        "requires confirmation before commands run. Developers are urged to update the extension.",
    ),
}


def _rss(now: datetime, base: str) -> str:
    def item(title, link, minutes_ago, desc):
        date = format_datetime(now - timedelta(minutes=minutes_ago))
        return (f"<item><title>{title}</title><link>{link}</link><pubDate>{date}</pubDate>"
                f"<description><![CDATA[<p>{desc}</p>]]></description></item>")

    items = [
        item(ARTICLES["1"][0], f"{base}/article/1", 30, "Fortinet has released security updates to fix a "
             "FortiWeb zero-day, CVE-2026-1111, that attackers are exploiting in the wild."),
        item("Marks &amp; Spencer confirms customer data stolen in ransomware attack", f"{base}/article/2", 120,
             "UK retailer Marks &amp; Spencer confirmed that customer data was stolen in a ransomware attack."),
        item("Webinar: How to secure your cloud in 2027", f"{base}/article/3", 60, "Register now for our webinar."),
        item(ARTICLES["4"][0], f"{base}/article/4", 300, "Palo Alto Networks announced it will acquire an "
             "identity security company for $2.1 billion."),
        item("Ancient article about an old breach", f"{base}/article/5", 60 * 24 * 10, "Old news."),
    ]
    return f'<?xml version="1.0"?><rss version="2.0"><channel><title>Mock A</title>{"".join(items)}</channel></rss>'


def _atom(now: datetime, base: str) -> str:
    def entry(title, link, minutes_ago, summary):
        date = (now - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return (f"<entry><title>{title}</title><link rel='alternate' href='{link}'/>"
                f"<id>{link}</id><updated>{date}</updated><summary>{summary}</summary></entry>")

    entries = [
        entry("Fortinet Confirms Active Exploitation of FortiWeb Vulnerability", f"{base}/article/6", 20,
              "Fortinet on Tuesday confirmed that a critical flaw in its FortiWeb web application firewall, "
              "CVE-2026-1111, is being actively exploited."),
        entry(ARTICLES["7"][0], f"{base}/article/7", 40,
              "A prompt injection flaw in an AI coding assistant lets malicious files run commands."),
        entry("Marks &amp; Spencer confirms customer data stolen in ransomware attack",
              f"{base}/article/2?utm_source=rss&amp;utm_medium=feed", 119, "Duplicate URL with tracking parameters."),
        entry("Salt Typhoon hackers breached another US telecom, officials say", f"{base}/article/8", 90,
              "Chinese state hackers known as Salt Typhoon breached another US telecom, officials said."),
    ]
    return f'<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Mock B</title>{"".join(entries)}</feed>'


def _general(now: datetime, base: str) -> str:
    date = format_datetime(now - timedelta(minutes=50))
    return (
        '<?xml version="1.0"?><rss version="2.0"><channel><title>Mock General</title>'
        f"<item><title>Best laptops for students this year</title><link>{base}/article/9</link>"
        f"<pubDate>{date}</pubDate><description>Our picks for thin and light laptops.</description></item>"
        f"<item><title>Hackers leak data stolen from automotive supplier</title><link>{base}/article/10</link>"
        f"<pubDate>{date}</pubDate><description>Hackers leaked data stolen in a cyberattack on a parts "
        "supplier.</description></item></channel></rss>"
    )


def _late(now: datetime, base: str) -> str:
    """Published after the first digest: new coverage of an old story, plus a brand-new story."""
    date = format_datetime(now - timedelta(minutes=5))
    return (
        '<?xml version="1.0"?><rss version="2.0"><channel><title>Mock Late</title>'
        "<item><title>Fortinet FortiWeb zero-day attacks widen as exploit code circulates</title>"
        f"<link>{base}/article/20</link><pubDate>{date}</pubDate><description>Attacks on the FortiWeb zero-day, "
        "CVE-2026-1111, are widening after exploit code began to circulate, researchers said. Fortinet urged "
        "customers that have not upgraded to do so.</description></item>"
        "<item><title>New ransomware group Nightjar hits three European hospitals</title>"
        f"<link>{base}/article/21</link><pubDate>{date}</pubDate><description>A previously unknown ransomware "
        "group calling itself Nightjar has disrupted three hospitals in Europe, forcing them to divert "
        "patients. The group demanded payment and threatened to leak patient records.</description></item>"
        "</channel></rss>"
    )


def _kev(now: datetime) -> dict:
    return {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "vulnerabilities": [
            {"cveID": "CVE-2026-1234", "vendorProject": "Citrix", "product": "NetScaler ADC",
             "vulnerabilityName": "Citrix NetScaler ADC Buffer Overflow Vulnerability",
             "dateAdded": now.strftime("%Y-%m-%d"),
             "shortDescription": "Citrix NetScaler ADC contains a buffer overflow vulnerability.",
             "requiredAction": "Apply mitigations per vendor instructions.",
             "dueDate": (now + timedelta(days=21)).strftime("%Y-%m-%d"),
             "knownRansomwareCampaignUse": "Known"},
            {"cveID": "CVE-2019-0001", "vendorProject": "Old", "product": "Thing",
             "vulnerabilityName": "Old Thing Vulnerability", "dateAdded": "2021-11-03",
             "shortDescription": "Old.", "requiredAction": "Patch.", "dueDate": "2021-12-01",
             "knownRansomwareCampaignUse": "Unknown"},
        ],
    }


def _nvd(now: datetime) -> dict:
    def cve(cve_id, score, desc, key="cvssMetricV31"):
        return {"cve": {"id": cve_id, "published": (now - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%S.000"),
                        "vulnStatus": "Received",
                        "descriptions": [{"lang": "en", "value": desc}],
                        "metrics": {key: [{"cvssData": {"baseScore": score}}]}}}

    return {"vulnerabilities": [
        cve("CVE-2026-2001", 9.8, "A vulnerability in Cisco Identity Services Engine allows an unauthenticated "
                                  "remote attacker to execute arbitrary commands."),
        cve("CVE-2026-2002", 9.1, "The Example Gallery plugin for WordPress is vulnerable to SQL injection."),
        cve("CVE-2026-2003", 7.5, "A medium issue that must be ignored."),
    ]}


HITS = web.AppKey("hits", dict)

# What a Google Form's response sheet looks like when published as CSV.
SUBSCRIBERS_CSV = (
    "Timestamp,Email Address,What would you like to do?\r\n"
    "12/1/2026 9:00:00,Alice@Example.org,Subscribe\r\n"
    "12/1/2026 9:05:00,bob@example.org,Subscribe\r\n"
    "12/1/2026 9:06:00,not-an-email,Subscribe\r\n"
    "12/1/2026 9:10:00,carol@example.org,Subscribe\r\n"
    "12/2/2026 8:00:00,bob@example.org,Unsubscribe\r\n"
    "12/2/2026 8:30:00,alice@example.org,Subscribe\r\n"
    "12/2/2026 9:00:00,dave@refused.example,Subscribe\r\n"
)


class MockLLM:
    """Records prompts and answers the three prompt types the app sends."""

    def __init__(self):
        self.calls: list[str] = []
        self.model_present = True
        self.long_overview = False

    def answer(self, system: str, user: str) -> dict:
        self.calls.append(user)
        if "same_event" in user:
            return {"same_event": "Salt Typhoon" in user or user.count("Marks") >= 2}
        if '"relevant"' in user:
            return {"relevant": True, "categories": ["AI", "Vulnerability"]}
        if '"overview"' in user and self.long_overview:
            return {"overview": " ".join(f"Sentence number {word} of the overview is here." for word in
                                         "one two three four five six seven eight nine ten eleven twelve".split())}
        if '"overview"' in user and "EARLIER briefing" in user:
            return {"overview": "A new ransomware group hitting European hospitals leads today's briefing. "
                                "The FortiWeb zero-day covered earlier is still developing, with attacks "
                                "widening as exploit code circulates."}
        if '"overview"' in user:
            return {"overview": "Exploitation of a FortiWeb zero-day leads today's briefing, alongside a "
                                "retail ransomware incident and continued vendor consolidation."}
        text = re.search(r'ARTICLE TEXT:\n"""\n(.*?)\n"""', user, re.DOTALL).group(1)
        sentences = re.split(r"(?<=\.)\s+", text)
        if "Marks & Spencer" in user:
            # A hallucination: the grounding check must reject this both times.
            return {"summary": "Marks & Spencer was breached through CVE-2099-9999, affecting 45,000,000 "
                               "customers according to the company, which is restoring its systems now.",
                    "why_it_matters": "Retailers are targets.", "market_impact": "none", "importance": 7}
        market = "none"
        if "Palo Alto Networks" in user:
            market = ("The acquisition could signal further consolidation and may weigh on Palo Alto "
                      "Networks (PANW) shares in the near term.")
        return {"summary": " ".join(sentences[:3]), "why_it_matters": "Affected organisations should review "
                "exposure and apply the vendor guidance described in the article.",
                "market_impact": market, "importance": 9 if "zero-day" in user else 6}


def build_app(llm: MockLLM, now: datetime | None = None) -> web.Application:
    now = now or datetime.now(timezone.utc)
    app = web.Application()
    hits: dict[str, int] = {}
    app[HITS] = hits

    def base(request: web.Request) -> str:
        return f"http://{request.host}"

    def count(request: web.Request) -> None:
        hits[request.path] = hits.get(request.path, 0) + 1

    async def feed_a(request):
        count(request)
        if request.headers.get("If-None-Match") == '"v1"':
            return web.Response(status=304)
        return web.Response(text=_rss(now, base(request)), content_type="application/rss+xml",
                            headers={"ETag": '"v1"'})

    async def feed_b(request):
        count(request)
        return web.Response(text=_atom(now, base(request)), content_type="application/atom+xml")

    async def feed_general(request):
        count(request)
        return web.Response(text=_general(now, base(request)), content_type="application/rss+xml")

    async def feed_html(request):
        count(request)
        return web.Response(text="<html><body><h1>Just a moment...</h1></body></html>", content_type="text/html")

    async def feed_flaky(request):
        count(request)
        return web.Response(status=503, headers={"Retry-After": "0"})

    async def article(request):
        count(request)
        entry = ARTICLES.get(request.match_info["n"])
        if entry is None:
            return web.Response(status=404)
        title, body = entry
        body += _PADDING
        paragraphs = "".join(f"<p>{s.strip()}.</p>" for s in body.split(". ") if s.strip())
        html = (f"<html><head><title>{title}</title></head><body><nav><p>Home News Subscribe to our "
                f"newsletter for more</p></nav><article><h1>{title}</h1>{paragraphs}</article>"
                "<footer><p>Copyright and cookie notice text that should be ignored</p></footer></body></html>")
        return web.Response(text=html.replace("..", "."), content_type="text/html")

    async def kev(request):
        count(request)
        return web.json_response(_kev(now))

    async def nvd(request):
        count(request)
        return web.json_response(_nvd(now))

    async def tags(request):
        return web.json_response({"models": [{"name": "mock:latest"}] if llm.model_present else []})

    async def chat(request):
        payload = await request.json()
        system, user = (m["content"] for m in payload["messages"])
        return web.json_response({"message": {"role": "assistant", "content": json.dumps(llm.answer(system, user))}})

    async def subscribers(request):
        count(request)
        return web.Response(text=SUBSCRIBERS_CSV, content_type="text/csv")

    async def subscribers_not_published(request):
        return web.Response(text="<!DOCTYPE html><html><body>Sign in to continue</body></html>",
                            content_type="text/html")

    async def feed_late(request):
        count(request)
        return web.Response(text=_late(now, base(request)), content_type="application/rss+xml")

    app.router.add_get("/feed/late.xml", feed_late)
    app.router.add_get("/subscribers.csv", subscribers)
    app.router.add_get("/subscribers-private", subscribers_not_published)
    app.router.add_get("/feed/a.xml", feed_a)
    app.router.add_get("/feed/b.xml", feed_b)
    app.router.add_get("/feed/general.xml", feed_general)
    app.router.add_get("/feed/html", feed_html)
    app.router.add_get("/feed/flaky", feed_flaky)
    app.router.add_get("/article/{n}", article)
    app.router.add_get("/kev.json", kev)
    app.router.add_get("/nvd", nvd)
    app.router.add_get("/api/tags", tags)
    app.router.add_post("/api/chat", chat)
    return app
