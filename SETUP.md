# Zendesk → VirusTotal + ThreatYeti Threat Analysis — Setup Guide

When a customer submits a Zendesk ticket that looks like a URL-flagging report, this service automatically:
1. **Classifies** the ticket (keywords + tags) to decide whether to run the scan
2. **Extracts** all URLs from the ticket body
3. **Scans in parallel** via VirusTotal (70+ engines) and ThreatYeti / Pulsedive (threat intel feeds + risk scoring)
4. **Posts a combined internal note** back on the ticket with verdicts, details, and direct report links

---

## 1. Prerequisites

- Python 3.11+
- **Zendesk API token** → Admin Center → Apps & Integrations → APIs → Zendesk API
- **VirusTotal API key** → https://www.virustotal.com/gui/join-us (free tier works)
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

Production (gunicorn):
```bash
gunicorn app:app -b 0.0.0.0:5000 -w 2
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

### 4b. Create the Trigger

1. Admin Center → **Objects & Rules → Triggers → Add trigger**
2. Conditions — Meet ALL:
   - `Ticket: Is` → `Created`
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

> **Note:** `{{ticket.tags}}` returns a space-separated string in Zendesk. The service splits it automatically.

> **Optional:** To also scan URLs in customer replies, add a second trigger on `Ticket: Updated` using `{{ticket.latest_comment}}` as `ticket_body`.

---

## 5. How ticket classification works

The service automatically decides whether to scan a ticket. It runs only if:

**Any of these Zendesk tags are present:**
`url_flag`, `suspicious_url`, `threat_report`, `url_scan`

**OR any of these keywords appear in the subject or body:**
`suspicious`, `phishing`, `malicious`, `malware`, `threat`, `unsafe`, `harmful`, `dangerous`,
`scam`, `spam`, `fraud`, `ransom`, `exploit`, `flag`, `report url`, `bad link`, `blocked url`, etc.

Tickets that don't match are silently skipped (logged as `skipped`).

---

## 6. What the internal note looks like

```
## 🔍 Automated URL Threat Analysis — Ticket #1042

URLs found in this ticket were scanned against VirusTotal and ThreatYeti (Pulsedive).

---

### 🔴 MALICIOUS — `http://evil-phishing-site.com`

| Source     | Verdict        | Detail                                        | Report       |
|------------|----------------|-----------------------------------------------|--------------|
| VirusTotal | 🔴 MALICIOUS   | 14 malicious / 2 suspicious out of 88 engines | [View](...)  |
| ThreatYeti | 🔴 MALICIOUS   | Risk factors: found in threat feeds; Threats: Phishing Kit | [View](...) |

---

⚠️ One or more URLs are MALICIOUS. Recommend immediate action.

— Automated scan by ConcealBrowse Threat Bot
```

---

## 7. Next steps / escalation ideas

- **Auto-tag the ticket** `threat-detected` → add a Zendesk trigger that fires when a tag contains `threat-detected`
- **Slack alert** for malicious hits → add a `requests.post` to a Slack incoming webhook inside `build_note()`
- **Set ticket priority to Urgent** → add `"priority": "urgent"` to the Zendesk PUT payload inside `post_internal_note()`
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
