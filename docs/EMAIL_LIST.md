# Emailing the digest to subscribers

Optional. When it is set up, the morning digest that goes to #daily-digest is also emailed to everyone on a sign-up list. It uses only free pieces: a Google Form for sign-up and unsubscribe, the form's Google Sheet as the list, and a free Gmail account to send from.

## How it works

```
Google Form ─▶ Google Sheet (responses) ─▶ published as CSV ─┐
                                                            ▼
scheduled digest posted to Discord ─▶ email rendered ─▶ read current subscribers ─▶ one email each, via Gmail
```

- **Signing up and leaving use the same form.** It asks for an email address and "Subscribe or Unsubscribe". The latest answer for an address wins, so unsubscribing takes effect at the next digest with no work from you.
- **One email per person.** Nobody sees anyone else's address.
- **Sent once.** If sending is interrupted, later runs send only to the people who have not had it yet, for up to 20 hours.
- **Only the scheduled digest is emailed.** A digest you force by hand goes to Discord only, unless you tick the second box.

## Privacy

The repository, its run logs and the saved database are public, so the list is kept away from all three:

- The addresses live only in your Google Sheet. They are never committed, never written to the log (only counts are), and never stored in the database (progress is tracked with keyed hashes that cannot be reversed).
- The sheet's published CSV link and the mailbox password are stored as GitHub secrets.
- **Treat the CSV link as a password.** Anyone who has it can read the list. If it leaks, stop publishing the sheet (File → Share → Publish to web → Stop publishing) and publish again for a new link.

## Setup

**1. A mailbox to send from.** Create a separate free Gmail account for this rather than using your personal one. Turn on 2-Step Verification for it, then create an app password at <https://myaccount.google.com/apppasswords>. The 16-character app password is what the bot logs in with.

**2. The form.** At <https://forms.google.com> create a blank form.
- In **Settings → Responses**, set **Collect email addresses** to **Responder input**.
- Add one multiple-choice question, required: "What would you like to do?" with the options **Subscribe** and **Unsubscribe**.
- In the **Responses** tab choose **Link to Sheets** and create a new spreadsheet.
- Use **Send** (or **Publish**) to get the form's public link. That is `SUBSCRIBE_FORM_URL`.

**3. Publish the sheet as CSV.** In the linked spreadsheet: **File → Share → Publish to web**, choose the **Form Responses 1** tab and **Comma-separated values (.csv)**, then **Publish**. The link it gives you is `SUBSCRIBERS_CSV_URL`.

**4. Four more repository secrets** (Settings → Secrets and variables → Actions):

| Name | Value |
|---|---|
| `SMTP_USERNAME` | the sending Gmail address |
| `SMTP_PASSWORD` | the 16-character app password |
| `SUBSCRIBERS_CSV_URL` | the published CSV link |
| `SUBSCRIBE_FORM_URL` | the form's public link |

**5. Test.** Sign yourself up through the form. Then **Actions → Threat Intel Feed → Run workflow**, tick both boxes, and run. The digest should reach your inbox a minute or so after it appears in Discord. The log of the "Build and post the digest" step says how many subscribers it was emailed to.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `EMAIL_FROM_NAME` | `Threat Intel Daily Digest` | The sender name people see |
| `EMAIL_FOOTER_NOTE` | empty | A line added to the bottom of every email, for example who runs the list |
| `EMAIL_EXTRA_RECIPIENTS` | empty | Addresses that always get the digest, comma separated. Store as a secret, not in the workflow file. |
| `EMAIL_MAX_RECIPIENTS` | `450` | Safety cap per digest |
| `SMTP_HOST`, `SMTP_PORT` | `smtp.gmail.com`, `587` | Change to send through a different mailbox provider |

To switch emailing off, delete the `SMTP_USERNAME` secret.

## Limits and things to know

- **List size.** A free Gmail account can send to roughly 500 recipients a day (quoted from memory; check Google's current limit). The cap above keeps you under it. This is a daily rate limit that resets, not a quota that runs out, but a list much beyond 400 needs a different sending service, and those are not free without limits.
- **Spam folders.** Mail from a new Gmail account to many people can land in spam at first. Ask subscribers to mark it "not spam" or add the address to their contacts.
- **Google may challenge the first login** from GitHub's servers. If the log says the mail server rejected the login, check the app password, then sign in to the sending account in a browser and approve any security prompt.
- **Consent.** Only add people who signed up themselves. Every email says why they are receiving it and how to unsubscribe. If the list grows beyond people you know, read up on the email rules that apply to you (for example CAN-SPAM in the US); `EMAIL_FOOTER_NOTE` is there if you need to identify yourself or give a postal address. This is not legal advice.
- **Not tested against real Gmail or a real Google Sheet.** The parsing, rendering, one-per-person sending, retry and privacy behaviour are covered by automated tests with stand-ins. Step 5 is the real test.
