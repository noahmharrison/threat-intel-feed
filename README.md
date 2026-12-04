# Threat Intel Feed

A free, self-hosted cybersecurity news service for Discord.

- **#news-feed** gets every relevant article as it is discovered: title, source, publication time, link and a category tag. No summaries.
- **#daily-digest** gets one ranked intelligence briefing a day: the most significant stories, each with a 3-4 sentence summary, why it matters, and potential market impact where applicable. It is trimmed to read in under five minutes.

Everything runs on your own Windows PC. News comes from public RSS feeds and two keyless government APIs. Summaries are written by an open model running locally in [Ollama](https://ollama.com). There are no paid APIs, no trials, no API keys and no quotas to run out.

```
46 RSS/Atom feeds ─┐
CISA KEV (JSON) ───┼─▶ collector ─▶ filter + classify ─▶ de-duplicate ─▶ SQLite ─┬─▶ #news-feed   (as discovered)
NIST NVD (JSON) ───┘                                      + rank                 └─▶ digest builder ─▶ #daily-digest (daily)
                                                                                       ▲
                                                                              local LLM (Ollama)
```

The design and the reasons behind it are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Two ways to run it

| | On your Windows PC | On GitHub Actions |
|---|---|---|
| Needs a computer left on | Yes | **No** |
| Set-up guide | [Quick start](#quick-start-windows) below | [docs/GITHUB_ACTIONS.md](docs/GITHUB_ACTIONS.md) |
| How it runs | One always-on bot (`run.bat`) | A scheduled job every 15 minutes; the model runs inside GitHub's runner once a day |
| Slash commands | Yes | No |
| Cost | Free | Free for a public repository |

Both use the same code, sources, filtering and digest logic. Use one at a time for a given pair of Discord channels.

**Optional: email the digest.** People can sign up through a Google Form and receive the morning digest by email, sent from a free Gmail account. See [docs/EMAIL_LIST.md](docs/EMAIL_LIST.md).

---

## Quick start (Windows)

You need about 20 minutes, most of it waiting for downloads.

1. **Install Python 3.10 or newer** from <https://www.python.org/downloads/windows/>. Tick **Add python.exe to PATH** in the installer.
2. **Put this folder somewhere permanent**, for example `C:\Users\<you>\threat-intel-feed`.
3. **Double-click `setup.bat`.** It creates a private Python environment in `.venv`, installs the dependencies and creates your `.env` file.
4. **Create the Discord bot and channels** (see [Discord setup](#discord-setup) below), then open `.env` in Notepad and fill in `DISCORD_TOKEN`, `NEWS_FEED_CHANNEL_ID` and `DAILY_DIGEST_CHANNEL_ID`.
5. **Install Ollama** from <https://ollama.com/download>, then open a Command Prompt and download a model:
   ```
   ollama pull llama3.2:3b
   ```
6. **Check everything.** In a Command Prompt in the project folder:
   ```
   ti doctor
   ```
   Every line should say `OK`. A `WARN` on the LLM line means the bot will still run but digests will use extracted sentences instead of written summaries.
7. **Check the news sources:**
   ```
   ti check-feeds
   ```
   See [News sources](#news-sources) for what to do about any `FAIL` lines.
8. **Preview without posting anything:**
   ```
   ti preview
   ```
   This collects live news and prints what would go to both channels.
9. **Send a test message to both channels:**
   ```
   ti test-discord
   ```
10. **Start the bot:** double-click `run.bat`. To have it start hidden every time you sign in, see [Run automatically](#run-automatically).

On its first cycle the bot posts articles from the last 3 hours to #news-feed (older ones are kept for the digest but not posted, so the channel is not flooded), and if the daily digest time has already passed today it posts the first digest straight away.

---

## Discord setup

The Developer Portal's layout changes from time to time; the names below are what to look for.

**Create the bot**

1. Go to <https://discord.com/developers/applications> and choose **New Application**. Name it (for example "Threat Intel").
2. Open the **Bot** page. Choose **Reset Token**, copy the token, and paste it into `.env` as `DISCORD_TOKEN`. Treat it like a password.
3. Leave all three **Privileged Gateway Intents** switched off. The bot does not need them.

**Invite it to your server**

4. Copy the **Application ID** from the **General Information** page and put it into this address in place of `YOUR_APP_ID`, then open the address in your browser and pick your server:
   ```
   https://discord.com/oauth2/authorize?client_id=YOUR_APP_ID&scope=bot%20applications.commands&permissions=19456
   ```
   `19456` grants exactly three permissions: View Channels, Send Messages and Embed Links.

**Create the channels and copy their IDs**

5. Create two text channels: `#news-feed` and `#daily-digest`. If they are private, add the bot (or its role) to each with View Channel, Send Messages and Embed Links.
6. In Discord, open **User Settings → Advanced** and switch on **Developer Mode**.
7. Right-click each channel, choose **Copy Channel ID**, and paste the IDs into `.env` as `NEWS_FEED_CHANNEL_ID` and `DAILY_DIGEST_CHANNEL_ID`.

**Slash commands** (visible to members with Manage Server; change that under Server Settings → Integrations):

| Command | What it does |
|---|---|
| `/intel status` | Articles collected and posted in the last 24 h, queue length, failing feeds, LLM status, time of next digest |
| `/intel sources` | Every source, with a warning mark on those that keep failing |
| `/intel digest` | Build and post a digest now (does not replace the scheduled one) |

---

## The local model

Ollama runs the model on your machine and starts itself when you sign in to Windows. Choose a model that fits your hardware and set it in `.env` as `OLLAMA_MODEL`:

| Model | Download | Suits |
|---|---|---|
| `llama3.2:3b` (default) | about 2 GB | Any recent PC with 8 GB RAM, no GPU needed. Roughly 20-60 s per story on CPU. |
| `qwen2.5:7b` | about 5 GB | 16 GB RAM or a GPU with 6 GB+ VRAM. Noticeably better summaries. |
| `qwen2.5:14b` | about 9 GB | A GPU with 12 GB+ VRAM. |

Any chat model from the Ollama library works; run `ollama pull <name>` and change `OLLAMA_MODEL`. Larger models follow the "use only the article text" instruction more reliably. On a slow CPU, raise `LLM_TIMEOUT_SECONDS`.

To run with no model at all, set `LLM_ENABLED=false`. The feed is unaffected and the digest uses sentences extracted from each article.

---

## How the "current news only" rule is enforced

The model is never asked what it knows. It is only asked to compress text the collector has just fetched.

1. Only articles collected from live sources inside the look-back window (24 h by default) are eligible.
2. For each selected story the bot downloads the article page, so the model sees the real text rather than a two-line RSS teaser. If one outlet blocks automated readers, it tries the next outlet covering the same story.
3. Headline, source and URL are copied from the collected article. The model never writes them.
4. The model's answer is checked against the article text. Any CVE ID, any number of three or more digits, or any stock ticker that does not appear in the source causes one retry with the problem pointed out. If the retry also fails, the entry falls back to sentences taken verbatim from the article and is labelled as an extract.
5. If Ollama is not running or the model is missing, the whole digest is produced extractively. Nothing is ever generated from memory.

**No repeats.** Every article behind a posted digest is remembered for seven days. A story that an earlier digest covered is not given an entry again. If it has new reporting, the opening summary (up to eight sentences) says it is still developing and links the latest article; if it has nothing new, it is left out. Digests you force by hand count as "already covered" too.

These checks catch the most damaging kinds of invention (wrong CVE, wrong figures, wrong company). They cannot catch every subtle misreading by a small model, so each entry links to its source and the digest says so.

---

## Commands

Run these in a Command Prompt in the project folder. `ti` is a shortcut for `.venv\Scripts\python.exe -m threatintel`.

| Command | Purpose |
|---|---|
| `ti run` (or `run.bat`) | Start the bot. `run.bat` also restarts it after a crash. |
| `ti doctor` | Check Python, configuration, database, Ollama, Discord token and channel access. |
| `ti check-feeds` | Fetch every source once and list which work. |
| `ti preview` | Collect live news and print the feed posts and a digest. Posts nothing, saves nothing. |
| `ti digest` | Print a digest built from the stored articles. Add `--post` to send it to Discord. |
| `ti test-discord` | Post a test message in both channels. |
| `ti cycle` | Run one collect-and-post cycle, then exit. This is what the GitHub Actions workflow runs. Options: `--feed-only`, `--digest-only`, `--force-digest`. |
| `ti digest-due` | Print whether today's digest is due and not yet posted. |
| `ti email-check` | Check the sending mailbox login and the subscriber list. Prints counts only, never addresses. |

---

## Run automatically

To start the bot hidden whenever you sign in to Windows, open PowerShell in the project folder and run:

```
powershell -ExecutionPolicy Bypass -File scripts\install_autostart.ps1
```

It creates a Scheduled Task named `ThreatIntelFeed` (or, if Windows will not allow that without administrator rights, a shortcut in your Startup folder). The bot then runs with no window and restarts itself if it stops. Follow it in `logs\threatintel.log` or with `/intel status`.

- **Stopping:** `powershell -ExecutionPolicy Bypass -File scripts\stop.ps1`
- **Removing autostart:** `powershell -ExecutionPolicy Bypass -File scripts\uninstall_autostart.ps1`

The PC has to be on and signed in for news to flow. If it is asleep at digest time, the digest is posted as soon as it wakes. In Windows power settings you may want to stop the PC sleeping while plugged in. Only one copy of the bot can run at a time; a second one refuses to start.

---

## Configuration

**`.env`** holds settings and the bot token. `.env.example` documents every option. The ones you are most likely to change:

| Setting | Default | Meaning |
|---|---|---|
| `TIMEZONE`, `DIGEST_TIME` | `America/Phoenix`, `08:00` | When the daily digest is posted |
| `POLL_INTERVAL_MINUTES` | `15` | How often sources are checked |
| `OLLAMA_MODEL` | `llama3.2:3b` | Local model used for summaries |
| `LLM_CLASSIFY` | `ambiguous` | `off`, `ambiguous` (ask the model only when keyword rules are unsure) or `all` |
| `SUPPRESS_NEAR_DUPLICATES` | `true` | Post a story once even when several outlets cover it |
| `MAX_POSTS_PER_CYCLE` | `20` | Upper bound on feed posts per cycle; the rest wait for the next cycle |
| `DIGEST_MAX_STORIES` | `8` | Stories in the digest (fewer if needed to stay under five minutes) |
| `HTTP_USER_AGENT` | a plain reader string | Change if a site rejects the default (see Troubleshooting) |

**`config/feeds.yaml`** lists the sources. Each has a `weight` (1-3, how much the ranker trusts it) and a `filter` (`strict` for general technology publications, so only clearly security-related items get through). The same file controls the CISA KEV and NVD collectors.

**`config/watchlist.yaml`** lists publicly traded companies and the names they go by in headlines. It drives the market-impact notes and decides which NVD CVEs are worth posting. It will go stale as companies list, merge or are acquired; edit it freely.

Restart the bot after changing any of these.

---

## News sources

46 feeds are configured, plus two structured sources:

- **Government and CERT:** CISA advisories and news, NCSC UK, SANS Internet Storm Center, **CISA Known Exploited Vulnerabilities** catalogue, **NIST NVD** (critical CVEs)
- **Original reporting:** Krebs on Security, BleepingComputer, The Record, The Hacker News, SecurityWeek, Dark Reading, CyberScoop, Help Net Security, Security Affairs, Infosecurity Magazine, Cybersecurity Dive, CSO Online, Schneier on Security, Risky Business News
- **Vendor threat research:** Microsoft Security, Google Security, Google Threat Intelligence (Mandiant), Project Zero, Cisco Talos, CrowdStrike, Recorded Future, Unit 42, Securelist, WeLiveSecurity, Sophos, SentinelLabs, Check Point Research, Malwarebytes, Rapid7, Zero Day Initiative, watchTowr, The DFIR Report, Elastic Security Labs, Wiz, Trail of Bits, PortSwigger Research, GitHub Security, AWS Security Bulletins
- **General technology press, security sections only:** Ars Technica, The Register, TechCrunch, WIRED

**The feed addresses could not be checked from the environment this project was built in** (it had no access to those sites). They are the publishers' usual addresses, but publishers move feeds, so run `ti check-feeds` once after setup. A failing feed does no harm: the bot logs it, skips it and carries on. To fix one, find the publisher's current RSS link and update `url` in `config/feeds.yaml`, or set `enabled: false`.

To add a source, append an entry to `config/feeds.yaml`:

```yaml
  - name: Example Security Blog
    url: https://example.com/feed/
    weight: 2
```

---

## Troubleshooting

| Symptom | What to do |
|---|---|
| `Discord rejected the bot token` | Reset the token in the Developer Portal and paste the new one into `.env`. |
| `the bot cannot see this channel` / `may not post` | Check the bot is in the server and has View Channel, Send Messages and Embed Links in both channels. `ti test-discord` confirms. |
| No `/intel` commands | Re-invite the bot using the address above (it includes the `applications.commands` scope). |
| A feed shows `HTTP 403` | The site rejects unfamiliar readers. Set `HTTP_USER_AGENT` in `.env` to your browser's user-agent string, or disable that feed. |
| A feed shows `not a valid RSS/Atom feed` | The address now returns a web page. Find the new feed address. |
| Digest entries say "extract from the article" | Ollama was not reachable, the model is not pulled, the call timed out, or the model's answer failed the grounding check. `ti doctor` and `logs\threatintel.log` say which. |
| Digest is slow | Normal on CPU. Use a smaller model, lower `DIGEST_MAX_STORIES`, or set `LLM_CLASSIFY=off`. |
| Too many posts in #news-feed | Lower `MAX_POSTS_PER_CYCLE`, disable noisy feeds, or set `post_to_feed: false` for NVD in `config/feeds.yaml`. |
| The same story appears twice | Different headlines for one event are sometimes not recognised as the same. Exact repeats of a URL are always removed. |
| Start again from scratch | Stop the bot and delete the `data` folder. |

Logs are in `logs\threatintel.log` (rotated at 2 MB, five files kept).

---

## What was and was not tested

Tested in the build environment (Linux, Python 3.13) with 50 automated tests, including full runs against a local mock of the feeds, article pages and Ollama: collection, filtering, classification, de-duplication, ranking, digest building, rejection of invented details, extractive fallback, Discord message size limits, queue behaviour when Discord errors, once-a-day digest posting, the one-shot mode used on GitHub Actions, and emailing the digest (with a stand-in mail server).

Not tested, because the build environment could not reach them: the real feed addresses, a real Discord server, a real Ollama model, the Windows `.bat`/`.ps1` scripts, the GitHub Actions workflow itself, and real Gmail and Google Sheets for the email list. Steps 6-9 of the quick start exist to check the first four on your machine; the first manual workflow run checks the last.

Run the tests yourself with:

```
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

---

## Project layout

```
threat-intel-feed/
├── setup.bat                 one-time setup (virtual environment, dependencies, .env)
├── run.bat                   start the bot in a window, restart on crash
├── ti.bat                    shortcut for the command line tools
├── requirements.txt
├── .env.example              every setting, documented
├── config/
│   ├── feeds.yaml            news sources, KEV and NVD settings
│   └── watchlist.yaml        public companies for market-impact notes
├── threatintel/
│   ├── cli.py                commands: run, doctor, check-feeds, preview, digest, test-discord
│   ├── config.py             loads .env and YAML, validates
│   ├── logging_setup.py      console + rotating file log
│   ├── models.py             Article, Story, Digest
│   ├── db.py                 SQLite storage
│   ├── http.py               polite HTTP client (throttle, retries, conditional GET)
│   ├── textutil.py           HTML to text, URL normalisation, sentences
│   ├── sources/
│   │   ├── rss.py            RSS/Atom collector
│   │   ├── kev.py            CISA Known Exploited Vulnerabilities
│   │   └── nvd.py            NIST NVD critical CVEs
│   ├── classify.py           relevance filter and category tags
│   ├── dedupe.py             same-story detection
│   ├── ranking.py            importance scoring
│   ├── market.py             watchlist matching
│   ├── pipeline.py           one collection cycle
│   ├── extract.py            article page to main text
│   ├── llm.py                Ollama client
│   ├── digest.py             digest builder and grounding checks
│   ├── formatting.py         Discord embeds and Markdown
│   ├── mailer.py             optional: email the digest to subscribers
│   └── bot.py                Discord bot, scheduler, slash commands
├── .github/workflows/
│   ├── threat-intel.yml      scheduled run on GitHub Actions (no PC needed)
│   └── tests.yml             runs the tests when the code changes
├── scripts/                  autostart, stop, uninstall (PowerShell); ci_state.sh (GitHub mode)
├── tests/                    unit and end-to-end tests with a mock server
├── docs/
│   ├── ARCHITECTURE.md       design and rationale
│   ├── GITHUB_ACTIONS.md     running without a PC
│   └── EMAIL_LIST.md         emailing the digest to a sign-up list
├── data/                     created at run time: threatintel.db
└── logs/                     created at run time: threatintel.log
```

---

## Future enhancements

Roughly in order of value for effort:

1. **SEC 8-K cyber disclosures.** EDGAR is free and public; Item 1.05 filings are the most direct market-impact signal there is.
2. **Vendor advisory feeds** (Microsoft MSRC, Cisco PSIRT, Fortinet PSIRT, Palo Alto) as first-class sources with severity parsing.
3. **EPSS scores** from FIRST (free API) to rank CVEs by likelihood of exploitation rather than CVSS alone.
4. **Reactions as feedback.** Count thumbs-up/down on feed posts and use them to adjust source weights.
5. **Semantic de-duplication** with a local embedding model in Ollama (for example `nomic-embed-text`) in place of word-overlap similarity.
6. **Weekly roundup** built from the stored daily digests.
7. **Per-topic threads or channels** (vulnerabilities, threat actors, market) driven by the category tag.
8. **Keyword alerts** that mention a role when a watched product or vendor appears in an exploited-vulnerability story.
9. **Price context for market notes** from a free daily-close source, shown alongside the ticker.
10. **Run on a Raspberry Pi or home server** as a third hosting option (GitHub Actions already removes the need for a PC).
11. **Web archive** of past digests exported from the database as static HTML.
