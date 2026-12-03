"""Configuration: .env for settings and secrets, YAML for sources and watchlist."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import time as dtime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent


class ConfigError(Exception):
    """Raised when configuration is missing or invalid. Message is user-facing."""


# ---------------------------------------------------------------------------
# env helpers
# ---------------------------------------------------------------------------
def _env(name: str, default: str = "") -> str:
    return (os.getenv(name) or default).strip()


def _env_bool(name: str, default: bool) -> bool:
    raw = _env(name)
    if not raw:
        return default
    return raw.lower() in {"1", "true", "yes", "on", "y"}


def _env_int(name: str, default: int, minimum: int | None = None) -> int:
    raw = _env(name)
    try:
        value = int(raw) if raw else default
    except ValueError as exc:
        raise ConfigError(f"{name} must be a whole number, got {raw!r}") from exc
    if minimum is not None and value < minimum:
        raise ConfigError(f"{name} must be at least {minimum}, got {value}")
    return value


def _env_float(name: str, default: float, minimum: float | None = None) -> float:
    raw = _env(name)
    try:
        value = float(raw) if raw else default
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number, got {raw!r}") from exc
    if minimum is not None and value < minimum:
        raise ConfigError(f"{name} must be at least {minimum}, got {value}")
    return value


def _resolve(path_str: str) -> Path:
    path = Path(path_str)
    return path if path.is_absolute() else ROOT / path


# ---------------------------------------------------------------------------
# data classes
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FeedSource:
    name: str
    url: str
    weight: int = 2
    strict: bool = False
    enabled: bool = True


@dataclass(frozen=True)
class KevConfig:
    enabled: bool = True
    url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    poll_minutes: int = 60


@dataclass(frozen=True)
class NvdConfig:
    enabled: bool = True
    url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    poll_minutes: int = 120
    min_cvss: float = 9.0
    max_per_poll: int = 5
    post_to_feed: bool = True
    watchlist_only: bool = True


@dataclass(frozen=True)
class Watchlist:
    companies: dict[str, tuple[str, ...]] = field(default_factory=dict)  # ticker -> aliases
    private: tuple[str, ...] = ()


@dataclass
class Settings:
    # Discord
    discord_token: str
    news_channel_id: int
    digest_channel_id: int
    # schedule
    timezone: ZoneInfo
    timezone_name: str
    digest_time: dtime
    poll_interval_minutes: int
    # LLM
    llm_enabled: bool
    ollama_url: str
    ollama_model: str
    llm_timeout: int
    llm_context_tokens: int
    llm_classify: str  # off | ambiguous | all
    # feed channel
    feed_max_age_hours: int
    first_run_post_hours: int
    max_posts_per_cycle: int
    post_delay_seconds: float
    suppress_near_duplicates: bool
    # digest
    digest_max_stories: int
    digest_lookback_hours: int
    fetch_full_text: bool
    # housekeeping
    db_path: Path
    log_dir: Path
    log_level: str
    retention_days: int
    user_agent: str
    # sources
    feeds: list[FeedSource] = field(default_factory=list)
    kev: KevConfig = field(default_factory=KevConfig)
    nvd: NvdConfig = field(default_factory=NvdConfig)
    watchlist: Watchlist = field(default_factory=Watchlist)
    # optional: email the digest to subscribers
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    email_from_name: str = "Threat Intel Daily Digest"
    subscribers_csv_url: str = ""
    subscribe_form_url: str = ""
    email_extra_recipients: tuple[str, ...] = ()
    email_max_recipients: int = 450
    email_pause_seconds: float = 1.0
    email_footer_note: str = ""

    @property
    def email_ready(self) -> bool:
        """True when a sending mailbox and at least one source of recipients are configured."""
        return bool(
            self.smtp_username and self.smtp_password
            and (self.subscribers_csv_url or self.email_extra_recipients)
        )

    @property
    def active_feeds(self) -> list[FeedSource]:
        return [f for f in self.feeds if f.enabled]

    def discord_problems(self) -> list[str]:
        """Human-readable list of what is missing before the bot can connect."""
        problems = []
        if not self.discord_token:
            problems.append("DISCORD_TOKEN is empty in .env")
        if not self.news_channel_id:
            problems.append("NEWS_FEED_CHANNEL_ID is empty in .env")
        if not self.digest_channel_id:
            problems.append("DAILY_DIGEST_CHANNEL_ID is empty in .env")
        return problems


# ---------------------------------------------------------------------------
# loaders
# ---------------------------------------------------------------------------
def _channel_id(name: str) -> int:
    raw = _env(name)
    if not raw:
        return 0
    if not re.fullmatch(r"\d{15,22}", raw):
        raise ConfigError(
            f"{name} should be a Discord channel ID (a 17-20 digit number), got {raw!r}. "
            "Enable Developer Mode in Discord, right-click the channel and choose Copy Channel ID."
        )
    return int(raw)


def load_feeds(path: Path) -> tuple[list[FeedSource], KevConfig, NvdConfig]:
    if not path.exists():
        raise ConfigError(f"Source list not found: {path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path.name} is not valid YAML: {exc}") from exc

    feeds: list[FeedSource] = []
    seen_urls: set[str] = set()
    for i, raw in enumerate(data.get("feeds") or [], start=1):
        if not isinstance(raw, dict) or not raw.get("name") or not raw.get("url"):
            raise ConfigError(f"{path.name}: feed #{i} needs both 'name' and 'url'")
        url = str(raw["url"]).strip()
        if url in seen_urls:
            continue
        seen_urls.add(url)
        weight = int(raw.get("weight", 2))
        feeds.append(
            FeedSource(
                name=str(raw["name"]).strip(),
                url=url,
                weight=max(1, min(3, weight)),
                strict=str(raw.get("filter", "normal")).lower() == "strict",
                enabled=bool(raw.get("enabled", True)),
            )
        )

    kev_raw = data.get("cisa_kev") or {}
    kev = KevConfig(
        enabled=bool(kev_raw.get("enabled", True)),
        url=str(kev_raw.get("url", KevConfig.url)),
        poll_minutes=max(15, int(kev_raw.get("poll_minutes", 60))),
    )
    nvd_raw = data.get("nvd") or {}
    nvd = NvdConfig(
        enabled=bool(nvd_raw.get("enabled", True)),
        url=str(nvd_raw.get("url", NvdConfig.url)),
        poll_minutes=max(30, int(nvd_raw.get("poll_minutes", 120))),
        min_cvss=float(nvd_raw.get("min_cvss", 9.0)),
        max_per_poll=max(1, int(nvd_raw.get("max_per_poll", 5))),
        post_to_feed=bool(nvd_raw.get("post_to_feed", True)),
        watchlist_only=bool(nvd_raw.get("watchlist_only", True)),
    )
    return feeds, kev, nvd


def load_watchlist(path: Path) -> Watchlist:
    if not path.exists():
        return Watchlist()
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path.name} is not valid YAML: {exc}") from exc
    companies = {
        str(ticker).strip(): tuple(str(a).strip() for a in (aliases or []) if str(a).strip())
        for ticker, aliases in (data.get("companies") or {}).items()
    }
    private = tuple(str(p).strip() for p in (data.get("private") or []) if str(p).strip())
    return Watchlist(companies=companies, private=private)


def load_settings(env_file: Path | None = None) -> Settings:
    """Read .env + YAML files. Raises ConfigError with a readable message."""
    load_dotenv(env_file or ROOT / ".env", override=False)

    tz_name = _env("TIMEZONE", "America/Phoenix")
    try:
        tz = ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ConfigError(
            f"TIMEZONE {tz_name!r} is not a known IANA time zone (example: America/Phoenix)"
        ) from exc

    digest_raw = _env("DIGEST_TIME", "08:00")
    match = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", digest_raw)
    if not match:
        raise ConfigError(f"DIGEST_TIME must look like 08:00 (24-hour HH:MM), got {digest_raw!r}")
    digest_time = dtime(int(match.group(1)), int(match.group(2)))

    llm_classify = _env("LLM_CLASSIFY", "ambiguous").lower()
    if llm_classify not in {"off", "ambiguous", "all"}:
        raise ConfigError("LLM_CLASSIFY must be one of: off, ambiguous, all")

    feeds, kev, nvd = load_feeds(ROOT / "config" / "feeds.yaml")
    watchlist = load_watchlist(ROOT / "config" / "watchlist.yaml")

    return Settings(
        discord_token=_env("DISCORD_TOKEN"),
        news_channel_id=_channel_id("NEWS_FEED_CHANNEL_ID"),
        digest_channel_id=_channel_id("DAILY_DIGEST_CHANNEL_ID"),
        timezone=tz,
        timezone_name=tz_name,
        digest_time=digest_time,
        poll_interval_minutes=_env_int("POLL_INTERVAL_MINUTES", 15, minimum=5),
        llm_enabled=_env_bool("LLM_ENABLED", True),
        ollama_url=_env("OLLAMA_URL", "http://localhost:11434").rstrip("/"),
        ollama_model=_env("OLLAMA_MODEL", "llama3.2:3b"),
        llm_timeout=_env_int("LLM_TIMEOUT_SECONDS", 240, minimum=10),
        llm_context_tokens=_env_int("LLM_CONTEXT_TOKENS", 4096, minimum=1024),
        llm_classify=llm_classify,
        feed_max_age_hours=_env_int("FEED_MAX_AGE_HOURS", 24, minimum=1),
        first_run_post_hours=_env_int("FIRST_RUN_POST_HOURS", 3, minimum=0),
        max_posts_per_cycle=_env_int("MAX_POSTS_PER_CYCLE", 20, minimum=1),
        post_delay_seconds=_env_float("POST_DELAY_SECONDS", 1.5, minimum=0.5),
        suppress_near_duplicates=_env_bool("SUPPRESS_NEAR_DUPLICATES", True),
        digest_max_stories=_env_int("DIGEST_MAX_STORIES", 8, minimum=1),
        digest_lookback_hours=_env_int("DIGEST_LOOKBACK_HOURS", 24, minimum=1),
        fetch_full_text=_env_bool("FETCH_FULL_TEXT", True),
        db_path=_resolve(_env("DB_PATH", "data/threatintel.db")),
        log_dir=_resolve(_env("LOG_DIR", "logs")),
        log_level=_env("LOG_LEVEL", "INFO").upper(),
        retention_days=_env_int("RETENTION_DAYS", 30, minimum=3),
        user_agent=_env("HTTP_USER_AGENT", "ThreatIntelFeed/1.0 (personal RSS reader; Python aiohttp)"),
        feeds=feeds,
        kev=kev,
        nvd=nvd,
        watchlist=watchlist,
        smtp_host=_env("SMTP_HOST", "smtp.gmail.com"),
        smtp_port=_env_int("SMTP_PORT", 587, minimum=1),
        smtp_username=_env("SMTP_USERNAME"),
        # Gmail shows app passwords in groups of four with spaces; accept either form.
        smtp_password=_env("SMTP_PASSWORD").replace(" ", ""),
        email_from_name=_env("EMAIL_FROM_NAME", "Threat Intel Daily Digest"),
        subscribers_csv_url=_env("SUBSCRIBERS_CSV_URL"),
        subscribe_form_url=_env("SUBSCRIBE_FORM_URL"),
        email_extra_recipients=tuple(
            a.strip() for a in _env("EMAIL_EXTRA_RECIPIENTS").replace(";", ",").split(",") if a.strip()
        ),
        email_max_recipients=_env_int("EMAIL_MAX_RECIPIENTS", 450, minimum=1),
        email_pause_seconds=_env_float("EMAIL_PAUSE_SECONDS", 1.0, minimum=0.0),
        email_footer_note=_env("EMAIL_FOOTER_NOTE"),
    )
