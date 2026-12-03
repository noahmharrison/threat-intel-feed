# Running on GitHub (no PC required)

GitHub Actions can run this project on GitHub's servers on a schedule. Nothing has to be installed or left running on your own computer, and for a public repository it costs nothing.

## How it works

GitHub cannot host a program that stays running, so this mode does not use the always-on bot. Instead a workflow (`.github/workflows/threat-intel.yml`) starts a fresh Linux machine every 15 minutes, runs one cycle and shuts down:

```
every 15 min ─▶ restore database ─▶ collect feeds ─▶ post new articles to #news-feed ─▶ save database
                                                              │
                              first run after DIGEST_TIME ────┘
                                                              ▼
                     install Ollama in the runner ─▶ load model (cached) ─▶ build digest ─▶ post to #daily-digest
```

- **Posting** uses the same bot token, through Discord's ordinary web API. No permanent connection is needed.
- **The local model still runs locally**, just on GitHub's machine instead of yours: the workflow installs Ollama inside the runner once a day, pulls the model (about 2 GB, cached between runs) and writes the digest there. No hosted AI API is involved.
- **Memory between runs.** Each runner starts empty, so the database that records what has already been posted is saved, compressed, to a branch named `state` at the end of every run and restored at the start of the next. That branch always holds a single commit, so the repository does not grow.

## Setup

1. **Create the Discord bot and the two channels** exactly as in the README's "Discord setup" section. You need the bot token and the two channel IDs.
2. **Create a new repository** on GitHub. Make it **public** (see "Public or private" below). Nothing secret is stored in the repository itself.
3. **Put the project in it**, so that `.github`, `threatintel`, `config`, `scripts` and `requirements.txt` sit at the top level of the repository. Either push with git, or on the repository page use **Add file → Upload files** and drag in the contents of the `threat-intel-feed` folder. Do not upload a `.env` file.
4. **Add three secrets:** repository **Settings → Secrets and variables → Actions → New repository secret**

   | Name | Value |
   |---|---|
   | `DISCORD_TOKEN` | the bot token |
   | `NEWS_FEED_CHANNEL_ID` | ID of #news-feed |
   | `DAILY_DIGEST_CHANNEL_ID` | ID of #daily-digest |

5. **Run it once by hand:** open the **Actions** tab (enable workflows if GitHub asks), choose **Threat Intel Feed**, then **Run workflow**. Tick "Build and post a digest now" to test the digest path as well.
6. **Read the run log.** A green run with articles in #news-feed means it is working. From then on it runs by itself.

To change the digest time, time zone, model or limits, edit the `env:` block at the top of `.github/workflows/threat-intel.yml`. To change sources, edit `config/feeds.yaml`. Changes take effect on the next run.

## Public or private

| | Public repository | Private repository |
|---|---|---|
| Actions minutes | Free and unlimited on standard runners | 2,000 free minutes a month on the Free plan |
| This workflow as shipped | Fits | Does not fit: 96 runs a day uses 3,000 or more minutes a month |
| What others can see | The code, your source list and the saved database of article metadata. Never the token or channel IDs. | Nothing |

A public repository is the only option that honours the project's "no quota that can run out" rule. If you want it private anyway, change the schedule to once an hour (`cron: "4 * * * *"`). That brings usage to somewhere between 1,000 and 1,900 minutes a month, which is inside the allowance but without much room.

## What is different from running on a PC

| | PC (`run.bat`) | GitHub Actions |
|---|---|---|
| Needs your computer on | Yes | No |
| Feed delay | Up to 15 minutes | Up to 15 minutes plus GitHub's queueing delay, which at busy times can be several minutes or more |
| Digest arrival | At the first cycle after `DIGEST_TIME` | Same, so typically within 15-30 minutes after `DIGEST_TIME` |
| `/intel` slash commands | Yes | No. Use **Actions → Run workflow** for a digest on demand, and the run logs for status. |
| Bot shown as online | Yes | No (it posts without staying connected) |
| LLM relevance second opinion on feed items | Optional | Off (`LLM_CLASSIFY=off`): no model is running during the 15-minute runs, so feed filtering is by keyword rules only |
| Model choice | Whatever your hardware runs | Small models only; `llama3.2:3b` is a sensible ceiling for a CPU-only runner |
| Feeds that block automated readers | Home connections are rarely blocked | Some publishers block data-centre addresses, so a few more feeds may return 403 |

You can keep both set-ups, but run only one at a time against the same Discord channels, or every article will be posted twice.

## Things to know

- **GitHub's rules are quoted from memory here** (unlimited minutes for public repositories, 2,000 a month for private on the Free plan, 5-minute minimum schedule interval, 10 GB cache per repository). They could not be looked up while this was written, so check GitHub's current documentation if any of them matters to you.
- **Automatic disabling.** GitHub switches off scheduled workflows in a public repository after 60 days without repository activity. The database commits this workflow makes should count as activity, so this should not happen, but if GitHub ever emails you about it, one click on **Enable workflow** in the Actions tab restores it.
- **Schedules are best effort.** GitHub may start a scheduled run late or, rarely, skip one. Nothing is lost: the next run picks up everything published since.
- **If the model step fails** (Ollama's installer unreachable, model download fails), the digest is still posted, built from sentences extracted from each article, and labelled as such.
- **If saving the database fails** at the end of a run, the next run may repost that run's articles. This should be rare.
- **Changing the model** means changing `OLLAMA_MODEL` in the workflow. A 7B model will run but takes several times longer per story on a CPU-only runner; watch the 50-minute job limit.
- **The workflow file pins `actions/checkout@v4`, `actions/setup-python@v5` and `actions/cache@v4`.** If GitHub warns in the run log that one is deprecated, raise the number.

## What was tested

Tested offline: the one-shot `cycle` command, the "is the digest due" check, the database save/restore script against a local git repository, and a simulation of successive fresh runners that share only the saved database file (no reposts, exactly one digest a day, forced digests work).

Not tested, because it can only be done on GitHub: the workflow file itself, installing Ollama inside a runner, the model cache, and timing on GitHub's hardware. Step 5 above is that test.
