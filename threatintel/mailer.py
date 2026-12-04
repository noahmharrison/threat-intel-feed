"""Emails the daily digest to an opt-in subscriber list.

Free building blocks only:
  * Sign-up and unsubscribe: a Google Form whose responses land in a Google
    Sheet, published as CSV. The bot reads that CSV each morning.
  * Sending: any ordinary mailbox over SMTP (a free Gmail account with an app
    password by default). One message per subscriber, so nobody sees anyone
    else's address.

Privacy rules this module keeps, because in the GitHub Actions set-up both the
run logs and the saved database are public:
  * subscriber addresses are never written to the log;
  * subscriber addresses are never written to the database. Progress is
    tracked with keyed hashes that cannot be turned back into addresses.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import html
import io
import logging
import re
import smtplib
import ssl
import time
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid

from .config import Settings
from .http import HttpClient, HttpError
from .models import Digest

log = logging.getLogger(__name__)

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}$")


class SubscriberListError(Exception):
    """The subscriber list could not be read. str() is safe to log."""


# --------------------------------------------------------------------------- #
# subscribers
# --------------------------------------------------------------------------- #
def _valid(address: str) -> bool:
    return len(address) <= 254 and bool(EMAIL_RE.match(address))


def parse_subscribers(body: bytes) -> list[str]:
    """Current subscribers from the form-responses CSV.

    Rows are read in order (Google appends responses chronologically) and the
    latest row for an address wins: a row containing the word "unsubscribe" in
    any other column removes the address, any other row adds it. That lets one
    form, with a "Subscribe / Unsubscribe" question, handle both.
    """
    text = body.decode("utf-8-sig", errors="replace")
    rows = [row for row in csv.reader(io.StringIO(text)) if any(cell.strip() for cell in row)]
    if not rows:
        return []

    header = [cell.strip().lower() for cell in rows[0]]
    email_col = next((i for i, name in enumerate(header) if "email" in name or "e-mail" in name), None)
    data = rows[1:]
    if email_col is None:
        # No recognisable header: use whichever column mostly holds addresses.
        width = max(len(row) for row in rows)
        counts = [sum(1 for row in rows if i < len(row) and _valid(row[i].strip().lower())) for i in range(width)]
        if not counts or max(counts) == 0:
            return []
        email_col = counts.index(max(counts))
        data = rows

    subscribed: dict[str, bool] = {}
    for row in data:
        if email_col >= len(row):
            continue
        address = row[email_col].strip().lower()
        if not _valid(address):
            continue
        wants_out = any("unsubscribe" in cell.lower() for i, cell in enumerate(row) if i != email_col)
        subscribed.pop(address, None)            # keep dict order = order of latest action
        subscribed[address] = not wants_out
    return [address for address, active in subscribed.items() if active]


async def fetch_subscribers(http: HttpClient, settings: Settings) -> list[str]:
    """Subscribers from the published sheet plus any EMAIL_EXTRA_RECIPIENTS."""
    found: list[str] = []
    if settings.subscribers_csv_url:
        try:
            resp = await http.get(settings.subscribers_csv_url, max_bytes=5_000_000, timeout=30)
        except HttpError as exc:
            # Never include the URL: it is the only thing protecting the list.
            raise SubscriberListError(f"could not download the subscriber sheet ({str(exc)[:60]})") from None
        head = resp.body[:300].lstrip().lower()
        if head.startswith((b"<!doctype html", b"<html")):
            raise SubscriberListError(
                "the subscriber sheet link returned a web page, not CSV. In Google Sheets use "
                "File > Share > Publish to web, pick the responses tab and 'Comma-separated values (.csv)', "
                "and use that link as SUBSCRIBERS_CSV_URL"
            )
        found = parse_subscribers(resp.body)

    for extra in settings.email_extra_recipients:
        address = extra.strip().lower()
        if _valid(address) and address not in found:
            found.append(address)

    if len(found) > settings.email_max_recipients:
        log.warning("Subscriber list has %d addresses; sending to the first %d only (EMAIL_MAX_RECIPIENTS)",
                    len(found), settings.email_max_recipients)
        found = found[: settings.email_max_recipients]
    return found


def recipient_key(settings: Settings, address: str) -> str:
    """Keyed hash used to remember 'already sent to' without storing the address.
    Without the mailbox password the hash cannot be tested against a guessed address."""
    key = (settings.smtp_password or "threatintel").encode("utf-8")
    return hmac.new(key, address.strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()[:24]


# --------------------------------------------------------------------------- #
# rendering
# --------------------------------------------------------------------------- #
_CATEGORY_COLOURS = {
    "Vulnerability": "#E67E22", "Breach": "#E74C3C", "Threat Actor": "#8E44AD", "Malware": "#C0392B",
    "Security Research": "#3498DB", "Industry News": "#7F8C8D", "Market Impact": "#27AE60",
    "AI": "#1ABC9C", "Technology": "#2980B9", "Policy & Law": "#95A5A6",
}


def render_email(digest: Digest, settings: Settings) -> tuple[str, str, str]:
    """(subject, plain-text body, HTML body) for a digest."""
    e = html.escape
    subject = f"Daily Cyber Intelligence Brief: {digest.date_label}"
    stats = (
        f"{len(digest.stories)} {'story' if len(digest.stories) == 1 else 'stories'}, "
        f"about {max(1, round(digest.reading_minutes))} min read, selected from "
        f"{digest.articles_considered} articles across {digest.sources_considered} sources "
        f"in the last {digest.window_hours} hours"
    )
    method = (
        f"Summaries are written by a local open-source model ({digest.model}) using only the text of the "
        "linked articles, then checked against that text."
        if digest.model
        else "Summaries are sentences extracted from the linked articles."
    )
    caution = "Confirm details at the source before acting. Market notes are general observations, not investment advice."
    if settings.subscribe_form_url:
        unsubscribe_text = f"To unsubscribe, open {settings.subscribe_form_url} and choose Unsubscribe."
        unsubscribe_html = (
            f'To unsubscribe, <a href="{e(settings.subscribe_form_url, quote=True)}" style="color:#5d6d7e">'
            "open the sign-up form</a> and choose Unsubscribe."
        )
    else:
        unsubscribe_text = unsubscribe_html = "To unsubscribe, reply to this email with the word unsubscribe."
    reason = "You are receiving this because you signed up for the daily digest."

    # ---- plain text ---------------------------------------------------------
    lines = [f"DAILY CYBER INTELLIGENCE BRIEF - {digest.date_label}", "", digest.overview, ""]
    if digest.continuing:
        lines.append("Still developing (covered in an earlier digest):")
        lines += [f"  - {c.title} ({c.source}): {c.url}" for c in digest.continuing]
        lines.append("")
    lines += [f"({stats})", ""]
    for i, story in enumerate(digest.stories, 1):
        p = story.primary
        others = [s for s in story.sources if s != p.source]
        lines += [f"{i}. {p.title}", f"   {p.source}" + (f" (also covered by {', '.join(others[:4])})" if others else ""),
                  f"   {p.url}", "", story.summary, ""]
        if story.why_it_matters:
            lines += [f"Why it matters: {story.why_it_matters}", ""]
        if story.market_impact:
            lines += [f"Potential market impact: {story.market_impact}", ""]
        lines += ["-" * 60, ""]
    lines += [method, caution, ""]
    if settings.email_footer_note:
        lines += [settings.email_footer_note, ""]
    lines += [reason, unsubscribe_text]
    text_body = "\n".join(lines)

    # ---- HTML ---------------------------------------------------------------
    blocks: list[str] = []
    for i, story in enumerate(digest.stories, 1):
        p = story.primary
        colour = _CATEGORY_COLOURS.get(p.primary_category, "#5D6D7E")
        others = [s for s in story.sources if s != p.source]
        source = e(p.source) + (f" &middot; also covered by {e(', '.join(others[:4]))}" if others else "")
        parts = [
            f'<div style="border-left:4px solid {colour};padding:2px 0 2px 14px;margin:0 0 26px 0">',
            f'<div style="font-size:12px;color:{colour};font-weight:bold;text-transform:uppercase;'
            f'letter-spacing:.4px">{e(", ".join(p.categories) or "Security News")}</div>',
            f'<h2 style="font-size:18px;line-height:1.3;margin:4px 0 6px 0">'
            f'<a href="{e(p.url, quote=True)}" style="color:#1a5fb4;text-decoration:none">{i}. {e(p.title)}</a></h2>',
            f'<div style="font-size:13px;color:#5d6d7e;margin:0 0 10px 0">{source}</div>',
            f'<p style="margin:0 0 10px 0">{e(story.summary)}</p>',
        ]
        if story.why_it_matters:
            parts.append(f'<p style="margin:0 0 10px 0"><strong>Why it matters:</strong> {e(story.why_it_matters)}</p>')
        if story.market_impact:
            parts.append('<p style="margin:0 0 10px 0"><strong>Potential market impact:</strong> '
                         f'{e(story.market_impact)}</p>')
        parts.append(f'<p style="margin:0"><a href="{e(p.url, quote=True)}" style="color:#1a5fb4">'
                     f'Read the article at {e(p.source)}</a></p></div>')
        blocks.append("".join(parts))

    footer_note = f'<p style="margin:0 0 8px 0">{e(settings.email_footer_note)}</p>' if settings.email_footer_note else ""
    continuing_html = ""
    if digest.continuing:
        items = "".join(
            f'<li style="margin:0 0 4px 0"><a href="{e(c.url, quote=True)}" style="color:#1a5fb4">{e(c.title)}</a>'
            f' <span style="color:#5d6d7e">&middot; {e(c.source)}</span></li>'
            for c in digest.continuing
        )
        continuing_html = (
            '<p style="margin:12px 0 4px 0"><strong>Still developing</strong> '
            '<span style="color:#5d6d7e">(covered in an earlier digest)</span></p>'
            f'<ul style="margin:0 0 8px 0;padding-left:20px">{items}</ul>'
        )
    html_body = (
        '<!DOCTYPE html><html><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1"></head>'
        '<body style="margin:0;padding:0;background:#f4f5f7">'
        '<div style="max-width:640px;margin:0 auto;padding:24px 20px;background:#ffffff;'
        'font-family:Segoe UI,Helvetica,Arial,sans-serif;font-size:15px;line-height:1.55;color:#1f2933">'
        '<div style="font-size:12px;color:#5d6d7e;text-transform:uppercase;letter-spacing:.6px">'
        "Daily Cyber Intelligence Brief</div>"
        f'<h1 style="font-size:22px;margin:4px 0 14px 0">{e(digest.date_label)}</h1>'
        f'<p style="margin:0 0 8px 0">{e(digest.overview)}</p>'
        + continuing_html +
        f'<p style="font-size:13px;color:#5d6d7e;margin:0 0 24px 0">{e(stats)}</p>'
        + "".join(blocks)
        + '<div style="border-top:1px solid #d9dde3;padding-top:14px;font-size:12px;line-height:1.5;color:#5d6d7e">'
        f'<p style="margin:0 0 8px 0">{e(method)} {e(caution)}</p>{footer_note}'
        f'<p style="margin:0">{e(reason)} {unsubscribe_html}</p></div></div></body></html>'
    )
    return subject, text_body, html_body


# --------------------------------------------------------------------------- #
# sending
# --------------------------------------------------------------------------- #
@dataclass
class SendOutcome:
    sent: list[str] = field(default_factory=list)        # accepted by the mail server
    rejected: list[str] = field(default_factory=list)    # server refused this address; do not retry
    error: str = ""                                      # set when sending stopped early


def _connect(settings: Settings, smtp_factory):
    server = smtp_factory(settings.smtp_host, settings.smtp_port, timeout=30)
    server.ehlo()
    server.starttls(context=ssl.create_default_context())
    server.ehlo()
    server.login(settings.smtp_username, settings.smtp_password)
    return server


def _message(settings: Settings, recipient: str, subject: str, text_body: str, html_body: str) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = formataddr((settings.email_from_name, settings.smtp_username))
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=settings.smtp_username.split("@")[-1] or "localhost")
    if settings.subscribe_form_url:
        msg["List-Unsubscribe"] = f"<{settings.subscribe_form_url}>"
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")
    return msg


def _describe(exc: Exception) -> str:
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return ("the mail server rejected the login. For Gmail, SMTP_PASSWORD must be a 16-character app "
                "password (Google Account > Security > 2-Step Verification > App passwords), not the "
                "account's normal password")
    return f"{type(exc).__name__}: {str(exc)[:120]}"


def check_login(settings: Settings, smtp_factory=None) -> tuple[bool, str]:
    """Try to log in to the mailbox. (ok, message safe to print)."""
    try:
        server = _connect(settings, smtp_factory or smtplib.SMTP)
    except (smtplib.SMTPException, OSError) as exc:
        return False, _describe(exc)
    try:
        server.quit()
    except (smtplib.SMTPException, OSError):
        pass
    return True, f"logged in to {settings.smtp_host} as the sending mailbox"


def send_all(
    settings: Settings,
    subject: str,
    text_body: str,
    html_body: str,
    recipients: list[str],
    smtp_factory=None,
    pause: float | None = None,
) -> SendOutcome:
    """Send one message per recipient over a single connection. Blocking: call
    it in a thread. Stops at the first connection-level failure and reports how
    far it got, so the caller can retry only the remainder."""
    outcome = SendOutcome()
    pause = settings.email_pause_seconds if pause is None else pause
    server = None
    try:
        server = _connect(settings, smtp_factory or smtplib.SMTP)
        for index, recipient in enumerate(recipients):
            try:
                server.send_message(_message(settings, recipient, subject, text_body, html_body))
                outcome.sent.append(recipient)
            except smtplib.SMTPRecipientsRefused:
                outcome.rejected.append(recipient)
                log.warning("The mail server refused subscriber #%d's address; skipping it", index + 1)
            if pause and index < len(recipients) - 1:
                time.sleep(pause)
    except (smtplib.SMTPException, OSError) as exc:
        outcome.error = _describe(exc)
    finally:
        if server is not None:
            try:
                server.quit()
            except (smtplib.SMTPException, OSError):
                pass
    return outcome
