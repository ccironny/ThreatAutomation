# Zendesk → VirusTotal + ThreatYeti Threat Analysis — Setup Guide

When a customer submits a Zendesk ticket that looks like a URL-flagging report, this service automatically:
1. **Classifies** the ticket (tags + ConcealBrowse pattern + keywords) to decide whether to scan
2. **Extracts** URLs from the ticket body (capped at `MAX_URLS_PER_TICKET`, default 3)
3. **ACKs the webhook immediately**, then scans in the background via VirusTotal (70+ engines) and ThreatYeti / Pulsedive (threat intel feeds + risk scoring)
4. **Posts a combined internal note** (HTML) back on the ticket with verdicts, defanged URLs, and report links
5. **Tags the ticket** `url_scan_done` plus a verdict tag (`url_scan_malicious` / `url_scan_suspicious` / `url_scan_clean` / `url_scan_error` / `url_scan_unknown`)

---

## 1. Prerequisites

- Python 3.11+
- **Zendesk API token** → Admin Center → Apps & Integrations → APIs → Zendesk API
- **VirusTotal API key** → https://www.virustotal.com/gui/join-us (free tier works: 4 req/min, 500/day)
- **ThreatYeti API key** → https://pulsedive.com/register (free tier works)
- A publicly reachable server (or `ngrok` for local testing)

---

## 2. Install & run

```bash
cd zendesk_virustotal_webhook
cp .env.example .env        # fill in credentials
pip install -r requirements.txt
python app.py               # starts on http://localhost:5000
```

Production (gunicorn — use threads so the webhook stays responsive while scans run):
```bash
gunicorn app:app -b 0.0.0.0:5000 -w 2 --threads 4
```

Local testing with ngrok:
```bash
ngrok http 5000
# copy the https://xxxx.ngrok.io URL for Zendesk webhook config
```

---

## 3. Deploy for free (Railway — recommended)

1. Push this folder to a GitHub repo
2. New Railway project → Deploy from GitHub
3. Add env vars from `.env.example` in Railway's Variables tab
4. Railway assigns a public HTTPS URL automatically

---

## 4. Configure Zendesk

### 4a. Create the Webhook

1. Admin Center → **Apps & Integrations → Webhooks → Create webhook**
2. Settings:
   - Name: `URL Threat Analyzer`
   - Endpoint URL: `https://your-server.com/webhook/zendesk`
   - Method: `POST`
   - Format: `JSON`
3. Copy the **Signing Secret** Zendesk generates → paste as `WEBHOOK_SECRET` in `.env`

> Signatures are verified per Zendesk's scheme: `base64(HMAC-SHA256(secret, timestamp + body))` using the `X-Zendesk-Webhook-Signature` and `X-Zendesk-Webhook-Signature-Timestamp` headers. If `WEBHOOK_SECRET` is unset, verification is skipped (dev only — always set it in production).

### 4b. Create the Trigger

1. Admin Center → **Objects & Rules → Triggers → Add trigger**
2. Conditions — Meet ALL:
   - `Ticket: Is` → `Created`
   - `Tags` → `Contains none of the following` → `url_scan_done`  ← **required: prevents re-scan loops**
3. Actions:
   - `Notify active webhook` → `URL Threat Analyzer`
   - JSON body:
     ```json
     {
       "ticket_id":      "{{ticket.id}}",
       "ticket_subject": "{{ticket.title}}",
       "ticket_body":    "{{ticket.description}}",
       "ticket_tags":    "{{ticket.tags}}"
     }
     ```

> **Note:** `{{ticket.tags}}` renders as a space-separated string; the service splits it (and also accepts a JSON array).

> **Optional:** To also scan URLs in customer replies, add a second trigger on `Ticket: Updated` using `{{ticket.latest_comment}}` as `ticket_body` — keep the `url_scan_done` exclusion condition, otherwise the bot's own note will re-fire the trigger.

---

## 5. How ticket classification works

The service scans a ticket only if **any** of these match:

1. **Tag match:** `url_flag`, `suspicious_url`, `threat_report`, `url_scan`, `concealbrowse`, `false_positive`, `device_intervention`, `url_flag_review`
2. **ConcealBrowse pattern** in the body: `The following url <URL> was flagged by ...`
3. **Keyword in the subject** (high signal): `suspicious`, `phishing`, `malicious`, `malware`, `threat`, `scam`, `fraud`, `false positive`, etc.
4. **Keyword in the body** — only counts if the body also contains a URL

Tickets already tagged `url_scan_done` are always skipped. Non-matching tickets are silently skipped (logged as `skipped`). At most `MAX_URLS_PER_TICKET` URLs are scanned (primary flagged URL first) to protect VirusTotal's free-tier quota.

---

## 6. What the internal note looks like

Posted as an **HTML internal note** (Zendesk's markdown doesn't render tables). URLs are defanged (`hxxp://evil-site[.]com`) so agents can't accidentally click them.

> ## 🔍 Automated URL Threat Analysis — Ticket #1042
>
> **ConcealBrowse context:** Reporter, Tenant, Device, Score, Action, URL Type (when present)
>
> ### 🔴 MALICIOUS — `hxxp://evil-phishing-site[.]com`
>
> | Source     | Verdict      | Detail                                        | Report |
> |------------|--------------|-----------------------------------------------|--------|
> | VirusTotal | 🔴 MALICIOUS | 14 malicious / 2 suspicious out of 88 engines | View   |
> | ThreatYeti | 🔴 MALICIOUS | Risk factors: found in threat feeds           | View   |
>
> ⚠️ **One or more URLs are MALICIOUS. Recommend immediate action.**
>
> — Automated scan by ConcealBrowse Threat Bot

If a scanner fails, its row shows the error and the overall verdict reports **scan failure requiring manual review** — failures are never reported as "clean."

---

## 7. Next steps / escalation ideas

The service already tags tickets with the verdict, so these are pure Zendesk config:

- **Auto-escalate malicious hits** → trigger on `Tags contains url_scan_malicious` → set priority Urgent / notify a group
- **Slack alert** for malicious hits → same trigger → notify a Slack webhook, or add a `requests.post` in `process_ticket()`
- **Auto-solve clean false-positive reports** → trigger on `url_scan_clean` + `false_positive`
- **Block the URL in ConcealBrowse** → call the Conceal API after a malicious verdict

---

## Folder structure

```
zendesk_virustotal_webhook/
├── app.py              # Flask webhook handler
├── requirements.txt
├── .env.example        # copy to .env, fill credentials
└── SETUP.md            # this file
```
