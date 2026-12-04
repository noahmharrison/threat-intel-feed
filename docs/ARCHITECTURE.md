# Threat Intel Feed: architecture and rationale

## Goals and constraints

| Requirement | How the design meets it |
|---|---|
| Zero recurring cost, nothing that stops when a quota runs out | RSS feeds, two keyless public JSON APIs, a local LLM, SQLite, a self-hosted Discord bot. No account other than Discord itself. |
| Current, verifiable news only | The LLM only ever sees text fetched in the last 24 hours and its output is checked against that text. |
| Runs on Windows, local, low maintenance | One Python process, one database file, one log file. Batch files for setup and start, optional hidden autostart. |
| Two channels with different jobs | A continuous raw feed and a once-a-day ranked digest, built from the same stored articles. |
| Error handling, logging, rate-limit protection | Every network call can fail without stopping the bot; per-host throttling and posting caps; rotating log. |

## Data flow

```
                     every 15 min                                                  once a day
┌──────────────┐   ┌───────────┐   ┌──────────────┐   ┌─────────────┐   ┌────────┐   ┌───────────────┐
│ RSS/Atom ×46 │──▶│ collector │──▶│ relevance +  │──▶│ same-story  │──▶│ SQLite │──▶│ digest builder│
│ CISA KEV     │   │ (http.py, │   │ category     │   │ detection + │   │        │   │ cluster, rank,│
│ NIST NVD     │   │ sources/) │   │ (classify.py)│   │ scoring     │   │        │   │ fetch article,│
└──────────────┘   └───────────┘   └──────┬───────┘   └─────────────┘   └───┬────┘   │ summarise,    │
                                          │ unsure?                         │        │ verify        │
                                          ▼                                 ▼        └───────┬───────┘
                                   ┌────────────┐                     #news-feed             ▼
                                   │ local LLM  │◀────────────────────────────────────  #daily-digest
                                   │ (Ollama)   │   summaries, importance, same-event checks
                                   └────────────┘
```

One process does all of it. `bot.py` owns a loop that, every poll interval, runs a collection cycle (`pipeline.py`), posts whatever is queued, and checks whether today's digest is due.

## Components and why they were chosen

### Sources: RSS first, two keyless APIs

RSS and Atom are the only way to follow dozens of publishers for free, indefinitely, without scraping or API keys. `feeds.yaml` holds 46 of them across four tiers: government/CERT, original reporting, vendor threat research, and the security sections of general technology press.

Two structured sources add things feeds do not carry well:

- **CISA KEV** is the authoritative list of vulnerabilities confirmed as exploited. A new entry is one of the strongest signals available, so it gets a large ranking boost.
- **NIST NVD** (CVE API 2.0) supplies newly published critical CVEs. Keyless access is rate limited to 5 requests per rolling 30 seconds, not capped by a quota; the collector makes 2 requests every 2 hours. Because dozens of critical CVEs are published daily, mostly for obscure software, only those naming a vendor on the watchlist are posted to the feed, with a per-poll cap. The rest are stored for de-duplication and the digest.

News APIs with "free tiers" (NewsAPI, GNews and similar) were rejected: they are trials or daily quotas, which the project rules out.

### Collector (`http.py`, `sources/`)

`aiohttp` is already a dependency of discord.py, so the collector adds no new networking library. The client is deliberately polite:

- at most 6 requests in flight, and at least 1 second between requests to the same host;
- conditional requests (`ETag` / `If-Modified-Since`), so an unchanged feed costs the publisher almost nothing;
- two retries with exponential backoff and jitter on timeouts and 429/5xx, honouring `Retry-After`;
- no retry on 403/404, which do not fix themselves;
- a response size cap.

A feed failure is recorded in the database (`feed_state`) and logged on the 1st and 3rd consecutive failure and every 20th after that, so a dead feed does not fill the log. `/intel sources` and `ti check-feeds` show which are failing.

### Storage (`db.py`)

SQLite in WAL mode: a single file, no server, part of Python's standard library, and fast enough by orders of magnitude for a few hundred articles a day. Tables: `articles`, `feed_state`, `digests` (an archive of every digest as Markdown), and a small key/value table. Articles are pruned after 30 days.

Each article has a posting state: pending, posted, skipped (kept for the digest but not posted, with a reason such as "same story as BleepingComputer" or "first-run backlog"), or filtered (irrelevant). Because the queue lives in the database, nothing is lost if Discord is unreachable or the PC restarts mid-cycle.

### Relevance and categories (`classify.py`)

A weighted keyword classifier assigns up to two tags from: Vulnerability, Breach, Threat Actor, Malware, Security Research, Industry News, Market Impact, AI, Technology, Policy & Law. A headline match counts double a body match.

Why keywords first rather than the LLM for everything:

- the feed must keep flowing when Ollama is off, busy or absent;
- classification of a security headline is mostly decided by a handful of unambiguous words;
- on a CPU-only PC, an LLM call per article would take longer than the polling interval on busy days.

The LLM is a second opinion, not the first. With `LLM_CLASSIFY=ambiguous` (the default) it is asked only about articles where the keyword evidence is weak, at most 15 per cycle, and can overrule both the relevance decision and the tags. Promotional items (webinars, deals, sponsored posts) are dropped by pattern. Sources marked `filter: strict` must show clear security vocabulary to pass.

### De-duplication and grouping (`dedupe.py`)

Three layers:

1. **Exact:** URLs are normalised (host case, `www.`, trailing slash, tracking parameters) and hashed. The same article arriving through two feeds is stored once.
2. **Feed time, conservative:** a new article is compared with the last 96 hours using TF-IDF cosine similarity over the headline (weighted ×3) and the first 60 words, plus a rule that the same CVE ID in both headlines means the same story. Above 0.52 the article joins the earlier article's cluster and, by default, is not posted again. The threshold is high on purpose: wrongly hiding a distinct story is worse than occasionally posting two takes on one.
3. **Digest time, looser:** pairs above 0.38 are merged. Pairs between 0.27 and 0.38 are borderline, and for those involving likely digest stories the LLM is asked a yes/no question: do these two headlines report the same event? Without an LLM, borderline pairs merge only if their headlines share at least two rare words (typically the name of a threat group, product or malware family).

TF-IDF was chosen over embeddings because it needs no model, is instant, and its failures are easy to reason about. Embeddings are listed as a future enhancement.

### Ranking (`ranking.py`)

A story's score is a sum of explainable parts:

| Component | Range | Notes |
|---|---|---|
| Source weight | 1-3 | From `feeds.yaml` |
| Category weight | 0.3-1.5 | Vulnerability, Threat Actor and Breach highest |
| Severity signals | 0-9 | Exploited in the wild, zero-day, emergency patch, critical/CVSS 9+, RCE, ransomware, nation-state, supply chain, critical infrastructure, large numbers, M&A/earnings. Headline match counts in full, body match half. |
| CISA KEV entry | +4 | Confirmed exploitation |
| Raw NVD record | −1 | No evidence of exploitation by itself |
| Watchlisted company | +0.75 | |
| Freshness | 0-1 | Decays over 24 h |
| Coverage | +1.5 per extra outlet, up to +6 | A story several newsrooms chose to cover is usually significant |

At digest time the LLM also rates each summarised story 1-10 and that rating shifts the score by up to about ±3, so the model's reading of the full article can reorder stories but cannot by itself promote something the evidence does not support. A cap on stories per category keeps one busy topic from taking over the digest.

### Digest builder (`digest.py`)

1. Load all non-filtered articles from the look-back window and rescore them.
2. Cluster them into stories and pick a primary article per story (prefer news over raw records, then source weight, then amount of text).
3. Select the top stories, with a few extra so the LLM rating can reorder them.
4. For each story, fetch the article page (`extract.py`) and extract the main text. If the first outlet cannot be read, try another outlet in the cluster and promote it if it yields substantially more text.
5. Ask the model for a JSON object: `summary`, `why_it_matters`, `market_impact`, `importance`. Ollama's structured-output mode constrains the reply to that schema.
6. Verify the reply against the source text (next section). Retry once, then fall back to an extract.
7. Reorder, trim to the configured number of stories, then drop from the bottom while the estimated reading time (220 words per minute) exceeds five minutes.
8. Ask for a two-sentence overview of the selected summaries, verified the same way, with a factual fallback.

### No repeats across digests

When a digest is posted, the ids of every article behind its entries are stored (`digest_items`). The next build loads the articles featured in the last seven days and clusters them together with the current window, so new coverage of an old story lands in the same group as the article that was featured. Each group then falls into one of three cases:

- no featured article in it: a new story, eligible for an entry;
- featured articles plus fresh ones: a story that is still developing. It gets no entry; the strongest fresh article is named and linked in the opening summary, and the fresh articles are recorded so they are not noted again;
- only featured articles: a pure repeat (for example two digests with overlapping windows), dropped.

The opening summary may run to eight sentences so there is room for those notes. Digests posted before this record existed are handled by reading the article links out of their archived text.

### Grounding: keeping the model honest

The requirement is that the system never summarises what it cannot verify from a current source. The design treats the model as a text compressor and nothing else:

- **Input control.** Prompts contain only the article text fetched this cycle, plus metadata the collector produced. The system prompt forbids outside knowledge.
- **No model-authored identifiers.** Headline, source name and URL come from the database.
- **Output verification.** `grounding_problems()` rejects an answer containing a CVE ID absent from the source, a number of three or more digits absent from the source (years excepted), or a ticker symbol that is neither in the source nor matched from the watchlist. Ordinary bracketed acronyms such as "(RCE)" are not mistaken for tickers.
- **Extractive fallback.** After one failed retry, or with no model, the summary is the article's leading sentences verbatim, "why it matters" is a generic line for the category, and the entry is labelled as an extract.

Limits worth knowing: the checks are lexical. They catch invented identifiers and figures, not a sentence that subtly misstates who did what. Larger models make that rarer; the link to the source is always one click away.

Market-impact notes are analysis rather than fact, so they are framed as possibilities, shown only when the model finds one applicable, and the digest carries a "not investment advice" line. The model is told which companies in the text are public (with ticker) or private, so it does not guess tickers.

### Local LLM (`llm.py`)

Ollama was chosen because it is free and open source, installs on Windows with one installer, starts with Windows, exposes a simple local HTTP API, and supports schema-constrained JSON output. The client:

- checks health once a minute at most, and logs a single warning when the model becomes unavailable and a single notice when it returns;
- serialises calls, since a home PC should run one generation at a time;
- falls back from schema-constrained output to plain JSON mode on older Ollama versions;
- returns `None` on any failure, which every caller treats as "use the non-LLM path".

### Discord (`bot.py`, `formatting.py`)

discord.py with only the `guilds` intent (no privileged intents, so no approval is needed). A bot rather than webhooks because it gives slash commands, proper permission errors and a single credential.

- **Feed posts** are embeds: linked title, Source, Published (as a Discord timestamp, so each reader sees their own time zone), Category, and the plain link. Colour follows the category.
- **Digest** is a header embed (overview, story count, reading time), one embed per story (summary, "Why it matters", "Potential market impact" when present, source link and other outlets), and a closing note on method. Embeds are packed into messages within Discord's limits (10 embeds and 6000 characters per message; every field is truncated to its own limit).
- **Rate limits.** discord.py queues requests and obeys Discord's 429 responses. In addition the bot posts at most 20 articles per cycle, 1.5 seconds apart, oldest first, and leaves the remainder queued.
- **Failures.** A permissions error is logged once with the fix. A transient Discord error stops posting for this cycle and leaves the queue intact. A payload Discord rejects outright is skipped so it cannot block the queue.

### Scheduling

No external scheduler. The loop checks each cycle whether the local time has passed `DIGEST_TIME` and today's digest has not been recorded. That makes the digest robust to a PC that was asleep or off at the scheduled minute: it is posted on the first cycle after waking. A built digest is cached until it is delivered, so a Discord outage does not cause the model to redo the work.

A file lock prevents two copies of the bot from running against the same database.

### Hosting without a PC (GitHub Actions)

The same pipeline also runs as a one-shot command, `python -m threatintel cycle`, which logs in to Discord's REST API without opening a gateway connection, runs one cycle and exits. `.github/workflows/threat-intel.yml` runs it every 15 minutes on a GitHub-hosted runner. Three things make that work on machines that start empty each time:

- **State** lives in the SQLite file, which `scripts/ci_state.sh` restores from and saves to a single-commit `state` branch around each run. The write-ahead log is folded into the main file on close so that one file is a complete copy.
- **The model** stays local and open source: once a day, when `digest-due` says so, the workflow installs Ollama in the runner, restores the model from the Actions cache and builds the digest. If that step fails the digest is still posted extractively.
- **No overlap:** a concurrency group ensures runs never execute at the same time.

What is given up is the gateway connection: no slash commands, and no LLM second opinion on feed items between digests. Details and limits are in [GITHUB_ACTIONS.md](GITHUB_ACTIONS.md).

## Failure behaviour at a glance

| What fails | What happens |
|---|---|
| One feed (timeout, 403, moved) | Logged, counted, skipped. Others unaffected. |
| Internet down | Cycle logs that every feed failed; next cycle tries again. |
| Ollama stopped or model missing | One warning. Feed continues; digest is extractive. |
| LLM invents a CVE, number or ticker | Answer rejected, one retry, then extract. |
| Article page blocked or paywalled | Next outlet in the cluster is tried; otherwise the RSS text is used. |
| Discord unreachable | Queue kept in SQLite; posting resumes. discord.py reconnects by itself. |
| Bot crashes | `run.bat` or the autostart loop restarts it after 30 seconds. |
| PC asleep at digest time | Digest posted on wake. |
| First run | Only the last 3 hours go to the feed; the rest is kept for the digest. |

## What it costs

Nothing recurring. Disk: the Python environment (about 100 MB), the model (2-9 GB), and a database that stays in the tens of megabytes. Electricity for a PC that is on anyway. Network traffic is a few megabytes per day.
