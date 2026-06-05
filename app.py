"""
Zendesk → VirusTotal + ThreatYeti URL Threat Analysis Webhook
--------------------------------------------------------------
Receives a Zendesk webhook, detects whether the ticket is a URL-flagging
submission, extracts URLs, scans them with VirusTotal and ThreatYeti
(Pulsedive) in a background worker, then posts a combined threat report
as a Zendesk internal note (HTML) and tags the ticket.

Required environment variables (set in .env):
  ZENDESK_SUBDOMAIN      e.g. "conceal"
  ZENDESK_EMAIL          agent email used for API auth
  ZENDESK_API_TOKEN      Zendesk API token
  VIRUSTOTAL_API_KEY     VirusTotal v3 API key
  THREATYETI_API_KEY     ThreatYeti / Pulsedive API key
  WEBHOOK_SECRET         Zendesk webhook signing secret (optional but recommended)
  MAX_URLS_PER_TICKET    max URLs scanned per ticket (default 3)
"""

import base64
import hashlib
import hmac
import html
import json
import logging
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

import requests
from dotenv import load_dotenv
from flask import Flask, abort, jsonify, request

load_dotenv()

app = Flask(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
ZENDESK_SUBDOMAIN  = os.environ["ZENDESK_SUBDOMAIN"]
ZENDESK_EMAIL      = os.environ["ZENDESK_EMAIL"]
ZENDESK_API_TOKEN  = os.environ["ZENDESK_API_TOKEN"]
VIRUSTOTAL_API_KEY = os.environ["VIRUSTOTAL_API_KEY"]
# New spelling preferred; old THRETYETI_API_KEY accepted for backward compat.
THREATYETI_API_KEY = os.getenv("THREATYETI_API_KEY") or os.getenv("THRETYETI_API_KEY")
if not THREATYETI_API_KEY:
    raise RuntimeError("Set THREATYETI_API_KEY in .env")
WEBHOOK_SECRET      = os.getenv("WEBHOOK_SECRET", "")
MAX_URLS_PER_TICKET = int(os.getenv("MAX_URLS_PER_TICKET", "3"))

ZENDESK_BASE = f"https://{ZENDESK_SUBDOMAIN}.zendesk.com/api/v2"
ZENDESK_AUTH = (f"{ZENDESK_EMAIL}/token", ZENDESK_API_TOKEN)
VT_BASE      = "https://www.virustotal.com/api/v3"
VT_HEADERS   = {"x-apikey": VIRUSTOTAL_API_KEY, "Accept": "application/json"}
PD_BASE      = "https://pulsedive.com/api"

# Tag added to the ticket once a scan completes. Used as an idempotency
# guard: tickets that already carry it are skipped, and the Zendesk trigger
# should exclude it (see SETUP.md) so note-posting can't re-fire the webhook.
DONE_TAG = "url_scan_done"

# Keywords that signal a ticket is about flagging a suspicious URL.
# Subject matches alone are enough; body matches also require a URL to be
# present in the body (see is_url_flagging_ticket).
URL_FLAG_KEYWORDS = [
    # Generic security terms (over-generic standalone words like "spam"/
    # "blocked" were removed to avoid scanning unrelated tickets)
    "suspicious", "phishing", "malicious", "malware", "threat", "unsafe",
    "harmful", "dangerous", "scam", "fraud", "ransom", "exploit",
    "flagg", "flag this", "report url", "report link", "blocked url",
    "suspicious url", "suspicious link", "bad link", "bad url",
    # ConcealBrowse ticket format identifiers
    "was flagged by", "false-positive", "false positive",
    "device_intervention", "url type:", "engine intervention",
    "action: block", "detectedby",
]

# Zendesk tags that also trigger the scan.
URL_FLAG_TAGS = {"url_flag", "suspicious_url", "threat_report", "url_scan",
                 "concealbrowse", "false_positive", "device_intervention",
                 "url_flag_review"}

# Regex to extract the flagged URL from ConcealBrowse ticket format:
# "The following url <URL> was flagged by ..."
CONCEAL_URL_REGEX = re.compile(
    r"[Tt]he following url\s+(https?://[^\s]+)\s+was flagged",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Signature verification
# ---------------------------------------------------------------------------

def _verify_signature(raw_body: bytes, signature: Optional[str],
                      timestamp: Optional[str]) -> bool:
    """
    Zendesk signs webhooks as base64(HMAC-SHA256(secret, timestamp + body)),
    sent in X-Zendesk-Webhook-Signature with the timestamp in
    X-Zendesk-Webhook-Signature-Timestamp.
    """
    if not WEBHOOK_SECRET:
        return True
    if not signature or not timestamp:
        log.warning("Missing webhook signature headers")
        return False
    digest = hmac.new(
        WEBHOOK_SECRET.encode(), timestamp.encode() + raw_body, hashlib.sha256
    ).digest()
    expected = base64.b64encode(digest).decode()
    return hmac.compare_digest(expected, signature)


# ---------------------------------------------------------------------------
# Ticket classification
# ---------------------------------------------------------------------------

def parse_tags(raw) -> list[str]:
    """Zendesk triggers send {{ticket.tags}} as a space-separated string."""
    if isinstance(raw, str):
        return raw.split()
    if isinstance(raw, list):
        return [str(t) for t in raw]
    return []


def is_url_flagging_ticket(subject: str, body: str, tags: list[str],
                           urls: list[str]) -> bool:
    """
    Return True if this ticket looks like a customer flagging a suspicious URL.

    Checks (in order):
      1. Explicit Zendesk tag match
      2. ConcealBrowse "was flagged" pattern in body
      3. Keyword match in subject (high signal)
      4. Keyword match in body (lower signal — requires a URL in the body)
    """
    if URL_FLAG_TAGS.intersection(tags):
        log.info("Ticket classified as URL-flagging via tag match")
        return True

    if CONCEAL_URL_REGEX.search(body or ""):
        log.info("Ticket classified as URL-flagging via ConcealBrowse pattern")
        return True

    subject_l = (subject or "").lower()
    for kw in URL_FLAG_KEYWORDS:
        if kw in subject_l:
            log.info("Ticket classified as URL-flagging via subject keyword '%s'", kw)
            return True

    if urls:
        body_l = (body or "").lower()
        for kw in URL_FLAG_KEYWORDS:
            if kw in body_l:
                log.info("Ticket classified as URL-flagging via body keyword '%s'", kw)
                return True

    return False


# ---------------------------------------------------------------------------
# URL extraction
# ---------------------------------------------------------------------------
URL_REGEX = re.compile(r"https?://[^\s\[\]<>\"')\},;]+", re.IGNORECASE)

def extract_urls(text: str) -> list[str]:
    """
    Extract URLs from ticket body. For ConcealBrowse tickets, the primary
    flagged URL is pulled from the 'The following url <X> was flagged' pattern
    and placed first. All other URLs in the body follow (deduped).
    """
    text = text or ""

    primary = CONCEAL_URL_REGEX.findall(text)
    all_urls = [re.sub(r"[.,!?]+$", "", u) for u in URL_REGEX.findall(text)]

    # Primary flagged URL first, then any others (e.g. links in signatures)
    ordered = list(dict.fromkeys(primary + all_urls))
    return ordered


def defang(url: str) -> str:
    """hxxp://example[.]com — display-safe, non-clickable form."""
    return re.sub(r"^http", "hxxp", url, flags=re.IGNORECASE).replace(".", "[.]")


# ---------------------------------------------------------------------------
# VirusTotal
# ---------------------------------------------------------------------------

def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _vt_check(r: requests.Response):
    if r.status_code == 429:
        raise RuntimeError("VirusTotal rate limit hit (free tier: 4 req/min, 500/day)")
    r.raise_for_status()


def analyze_url_virustotal(url: str) -> dict:
    url_id = _vt_url_id(url)
    r = requests.get(f"{VT_BASE}/urls/{url_id}", headers=VT_HEADERS, timeout=15)

    if r.status_code == 404:
        submit = requests.post(
            f"{VT_BASE}/urls", headers=VT_HEADERS, data={"url": url}, timeout=15
        )
        _vt_check(submit)
        analysis_id = submit.json()["data"]["id"]

        for _ in range(10):
            time.sleep(3)
            poll = requests.get(
                f"{VT_BASE}/analyses/{analysis_id}", headers=VT_HEADERS, timeout=15
            )
            _vt_check(poll)
            poll_data = poll.json()["data"]
            if poll_data["attributes"]["status"] == "completed":
                return _vt_build_result(url, poll_data["attributes"]["stats"], url_id)
        raise TimeoutError(f"VirusTotal timed out for {url}")

    _vt_check(r)
    stats = r.json()["data"]["attributes"]["last_analysis_stats"]
    return _vt_build_result(url, stats, url_id)


def _vt_build_result(url: str, stats: dict, url_id: str) -> dict:
    malicious  = stats.get("malicious",  0)
    suspicious = stats.get("suspicious", 0)
    harmless   = stats.get("harmless",   0)
    undetected = stats.get("undetected", 0)
    total      = malicious + suspicious + harmless + undetected

    if malicious > 0:
        verdict = "🔴 MALICIOUS"
    elif suspicious > 0:
        verdict = "🟠 SUSPICIOUS"
    else:
        verdict = "🟢 CLEAN"

    return {
        "source":      "VirusTotal",
        "url":         url,
        "verdict":     verdict,
        "malicious":   malicious,
        "suspicious":  suspicious,
        "harmless":    harmless,
        "undetected":  undetected,
        "total":       total,
        "permalink":   f"https://www.virustotal.com/gui/url/{url_id}",
        "detail":      f"{malicious} malicious / {suspicious} suspicious out of {total} engines",
    }


# ---------------------------------------------------------------------------
# ThreatYeti (Pulsedive)
# ---------------------------------------------------------------------------

def _pd_verdict(risk: str) -> str:
    r = (risk or "unknown").lower()
    if r in ("high", "critical"):
        return "🔴 MALICIOUS"
    elif r in ("medium",):
        return "🟠 SUSPICIOUS"
    elif r in ("low", "very low", "none"):
        return "🟢 CLEAN"
    else:
        return "⚪ UNKNOWN"


def analyze_url_threatyeti(url: str) -> dict:
    """
    Look up the URL on Pulsedive. If not found, submit for scanning and poll.
    Returns a standardised result dict.
    """
    params_base = {"key": THREATYETI_API_KEY}

    # Step 1: Try existing indicator lookup
    r = requests.get(
        f"{PD_BASE}/indicator.php",
        params={**params_base, "indicator": url},
        timeout=15,
    )
    try:
        data = r.json()
    except ValueError:
        data = {}
    error = (data.get("error") or "").lower()

    if r.status_code == 200 and not error:
        return _pd_build_result(url, data.get("risk", "unknown"),
                                data.get("riskfactors", []),
                                data.get("threats", []), data.get("feeds", []),
                                data.get("iid"))

    not_found = r.status_code == 404 or "not found" in error
    if not not_found:
        raise RuntimeError(
            f"ThreatYeti lookup failed (HTTP {r.status_code}): "
            f"{data.get('error') or r.text[:200]}"
        )

    # Step 2: Not found — submit for scan (POST per Pulsedive API docs)
    submit = requests.post(
        f"{PD_BASE}/analyze.php",
        data={**params_base, "value": url, "probe": 0},
        timeout=15,
    )
    submit.raise_for_status()
    qid = submit.json().get("qid")
    if not qid:
        raise ValueError(f"ThreatYeti: no qid returned for {url}")

    # Step 3: Poll for results (max ~30 s, every 500 ms)
    for _ in range(60):
        time.sleep(0.5)
        poll = requests.get(
            f"{PD_BASE}/analyze.php",
            params={**params_base, "qid": qid},
            timeout=15,
        )
        poll.raise_for_status()
        poll_data = poll.json()
        if poll_data.get("status") in ("done", "success") and poll_data.get("data"):
            d = poll_data["data"]
            return _pd_build_result(url, d.get("risk", "unknown"),
                                    d.get("riskfactors", []),
                                    d.get("threats", []), d.get("feeds", []),
                                    d.get("iid"))

    raise TimeoutError(f"ThreatYeti timed out for {url}")


def _pd_build_result(url: str, risk: str, riskfactors: list,
                     threats: list, feeds: list, iid) -> dict:
    verdict = _pd_verdict(risk)

    factor_lines = [f["description"] for f in riskfactors if f.get("description")]
    threat_names = [t["name"] for t in threats if t.get("name")]
    feed_names   = [f["name"] for f in feeds if f.get("name")]

    detail_parts = []
    if factor_lines:
        detail_parts.append("Risk factors: " + ", ".join(factor_lines))
    if threat_names:
        detail_parts.append("Threats: " + ", ".join(threat_names))
    if feed_names:
        detail_parts.append("Feeds: " + ", ".join(feed_names[:3]))

    permalink = f"https://pulsedive.com/indicator/?iid={iid}" if iid else "https://pulsedive.com"

    return {
        "source":    "ThreatYeti",
        "url":       url,
        "verdict":   verdict,
        "risk":      risk,
        "detail":    "; ".join(detail_parts) if detail_parts else f"Risk level: {risk}",
        "permalink": permalink,
    }


# ---------------------------------------------------------------------------
# Scan both sources in parallel
# ---------------------------------------------------------------------------

def scan_url(url: str) -> dict:
    """
    Run VirusTotal and ThreatYeti scans concurrently.
    Returns { "url": ..., "vt": {...}, "ty": {...}, "errors": {source: msg} }
    """
    results = {"url": url, "vt": None, "ty": None, "errors": {}}

    with ThreadPoolExecutor(max_workers=2) as ex:
        futures = {
            ex.submit(analyze_url_virustotal, url): "vt",
            ex.submit(analyze_url_threatyeti, url): "ty",
        }
        for future in as_completed(futures):
            key = futures[future]
            try:
                results[key] = future.result()
            except Exception as exc:
                log.error("  [%s] failed for %s: %s", key.upper(), url, exc)
                results["errors"][key] = str(exc)

    return results


# ---------------------------------------------------------------------------
# Build Zendesk note (HTML — Zendesk markdown doesn't render tables)
# ---------------------------------------------------------------------------
_SEVERITY_ORDER = {
    "🔴 MALICIOUS":  0,
    "🟠 SUSPICIOUS": 1,
    "⚠️ SCAN ERROR": 2,   # ranks above CLEAN so failures never read as clean
    "⚪ UNKNOWN":    3,
    "🟢 CLEAN":      4,
}

def _worst_verdict(*verdicts) -> str:
    return min((v for v in verdicts if v), key=lambda v: _SEVERITY_ORDER.get(v, 99))


# Patterns to pull context fields out of ConcealBrowse ticket bodies.
# Emails may arrive markdown-wrapped — "[user@x.com](mailto:user@x.com)" —
# so email patterns capture the bare address only.
_EMAIL = r"\[?([\w.+-]+@[\w.-]+\w)"
_CONCEAL_FIELDS = {
    "Reporter":    re.compile(r"flagged by\s+" + _EMAIL, re.IGNORECASE),
    "Tenant":      re.compile(r"in tenant\s+(.+?)\s*\(", re.IGNORECASE),
    "Tenant ID":   re.compile(r"in tenant\s+.+?\(([0-9a-f-]{36})\)", re.IGNORECASE),
    "User":        re.compile(r"User:\s*" + _EMAIL, re.IGNORECASE),
    "Device":      re.compile(r"Device:\s*(.+?)\s*\(", re.IGNORECASE),
    "Score":       re.compile(r"Score:\s*(\d+)", re.IGNORECASE),
    "Action":      re.compile(r"Action:\s*(\w+)", re.IGNORECASE),
    "URL Type":    re.compile(r"URL Type:\s*(\S+)", re.IGNORECASE),
    "Detected By": re.compile(r"DetectedBy:\s*(\S+)", re.IGNORECASE),
}

def _extract_conceal_context(body: str) -> dict:
    ctx = {}
    for label, pattern in _CONCEAL_FIELDS.items():
        m = pattern.search(body)
        if m:
            ctx[label] = m.group(1).strip()
    return ctx


def _row(source: str, verdict: str, detail: str, permalink: Optional[str]) -> str:
    link = f'<a href="{html.escape(permalink, quote=True)}">View</a>' if permalink else "—"
    return (f"<tr><td>{html.escape(source)}</td><td>{verdict}</td>"
            f"<td>{html.escape(detail)}</td><td>{link}</td></tr>")


def build_note(scan_results: list[dict], ticket_id, ticket_body: str = "") -> tuple[str, str]:
    """
    Build the internal note as HTML (for Zendesk's html_body field).
    Returns (html_note, overall_worst_verdict).
    """
    parts = [
        f"<h2>🔍 Automated URL Threat Analysis — Ticket #{html.escape(str(ticket_id))}</h2>",
        "<p>URLs found in this ticket were scanned against <b>VirusTotal</b> and "
        "<b>ThreatYeti (Pulsedive)</b>. Scanned URLs are shown defanged "
        "(<code>hxxp</code>, <code>[.]</code>) — do not visit them directly.</p>",
    ]

    ctx = _extract_conceal_context(ticket_body or "")
    if ctx:
        items = "".join(f"<li>{html.escape(k)}: <code>{html.escape(v)}</code></li>"
                        for k, v in ctx.items())
        parts.append(f"<p><b>ConcealBrowse context:</b></p><ul>{items}</ul>")

    overall_worst = "🟢 CLEAN"

    for sr in scan_results:
        url = sr["url"]
        vt  = sr.get("vt")
        ty  = sr.get("ty")

        vt_verdict = vt["verdict"] if vt else "⚠️ SCAN ERROR"
        ty_verdict = ty["verdict"] if ty else "⚠️ SCAN ERROR"
        combined   = _worst_verdict(vt_verdict, ty_verdict)
        overall_worst = _worst_verdict(overall_worst, combined)

        parts.append(f"<h3>{combined} — <code>{html.escape(defang(url))}</code></h3>")

        rows = []
        if vt:
            rows.append(_row("VirusTotal", vt["verdict"], vt["detail"], vt["permalink"]))
        else:
            rows.append(_row("VirusTotal", "⚠️ Error",
                             sr["errors"].get("vt", "unknown error"), None))
        if ty:
            rows.append(_row("ThreatYeti", ty["verdict"], ty["detail"], ty["permalink"]))
        else:
            rows.append(_row("ThreatYeti", "⚠️ Error",
                             sr["errors"].get("ty", "unknown error"), None))

        parts.append(
            "<table><thead><tr><th>Source</th><th>Verdict</th><th>Detail</th>"
            "<th>Report</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
        )

    if "🔴" in overall_worst:
        summary = "⚠️ <b>One or more URLs are MALICIOUS. Recommend immediate action.</b>"
    elif "🟠" in overall_worst:
        summary = "⚠️ <b>One or more URLs are SUSPICIOUS. Manual review recommended.</b>"
    elif "⚠️" in overall_worst:
        summary = "⚠️ <b>One or more scans failed — verdicts incomplete. Manual review required.</b>"
    elif "⚪" in overall_worst:
        summary = "⚪ <b>Verdict unknown for one or more URLs. Manual review recommended.</b>"
    else:
        summary = "✅ All scanned URLs appear clean across both sources."

    parts.append(f"<p>{summary}</p>")
    parts.append("<p><i>— Automated scan by ConcealBrowse Threat Bot</i></p>")
    return "".join(parts), overall_worst


def _verdict_tag(overall: str) -> str:
    if "🔴" in overall:
        return "url_scan_malicious"
    if "🟠" in overall:
        return "url_scan_suspicious"
    if "⚠️" in overall:
        return "url_scan_error"
    if "⚪" in overall:
        return "url_scan_unknown"
    return "url_scan_clean"


# ---------------------------------------------------------------------------
# Post internal note to Zendesk
# ---------------------------------------------------------------------------

def post_internal_note(ticket_id, html_body: str, extra_tags: Optional[list[str]] = None):
    payload = {
        "ticket": {
            "comment": {"html_body": html_body, "public": False},
        }
    }
    r = requests.put(
        f"{ZENDESK_BASE}/tickets/{ticket_id}.json",
        auth=ZENDESK_AUTH,
        json=payload,
        timeout=15,
    )
    r.raise_for_status()
    log.info("Posted internal note to ticket #%s", ticket_id)

    if extra_tags:
        # update_many supports additional_tags (append without clobbering
        # tags added by agents/triggers in the meantime)
        r2 = requests.put(
            f"{ZENDESK_BASE}/tickets/update_many.json",
            params={"ids": str(ticket_id)},
            auth=ZENDESK_AUTH,
            json={"ticket": {"additional_tags": extra_tags}},
            timeout=15,
        )
        if r2.ok:
            log.info("Tagged ticket #%s with %s", ticket_id, extra_tags)
        else:
            log.warning("Failed to tag ticket #%s (HTTP %s): %s",
                        ticket_id, r2.status_code, r2.text[:200])


# ---------------------------------------------------------------------------
# Background processing
# ---------------------------------------------------------------------------
# Scans can take 30s+ per source; Zendesk webhooks time out in ~10s and
# retry on failure, which would cause duplicate scans and notes. So the
# webhook ACKs immediately and the scan runs in a background thread.
_in_flight: set = set()
_in_flight_lock = threading.Lock()


def process_ticket(ticket_id, ticket_body: str, urls: list[str]):
    try:
        log.info("Scanning %d URL(s) from ticket #%s: %s", len(urls), ticket_id, urls)
        # Sequential across URLs: gentler on VirusTotal free-tier rate limits
        scan_results = [scan_url(url) for url in urls]

        note_html, overall = build_note(scan_results, ticket_id, ticket_body)
        post_internal_note(ticket_id, note_html, [DONE_TAG, _verdict_tag(overall)])
        log.info("Ticket #%s done — overall verdict: %s", ticket_id, overall)
    except Exception:
        log.exception("Background processing failed for ticket #%s", ticket_id)
    finally:
        with _in_flight_lock:
            _in_flight.discard(str(ticket_id))


# ---------------------------------------------------------------------------
# Webhook endpoint
# ---------------------------------------------------------------------------

@app.route("/webhook/zendesk", methods=["POST"])
def zendesk_webhook():
    raw_body = request.get_data()

    sig = request.headers.get("X-Zendesk-Webhook-Signature")
    ts  = request.headers.get("X-Zendesk-Webhook-Signature-Timestamp")
    if not _verify_signature(raw_body, sig, ts):
        log.warning("Signature verification failed")
        abort(401)

    try:
        payload = json.loads(raw_body)
    except json.JSONDecodeError:
        abort(400)

    ticket_id   = payload.get("ticket_id")
    ticket_body = payload.get("ticket_body", "")
    subject     = payload.get("ticket_subject", "")
    tags        = parse_tags(payload.get("ticket_tags"))

    if not ticket_id:
        log.error("Payload missing ticket_id: %s", payload)
        abort(400)

    log.info("Ticket #%s received — subject: %s | tags: %s", ticket_id, subject, tags)

    # ── Idempotency: skip tickets already scanned ────────────────────────────
    if DONE_TAG in tags:
        log.info("Ticket #%s already scanned (%s tag) — skipping", ticket_id, DONE_TAG)
        return jsonify({"status": "skipped", "reason": "already_scanned"}), 200

    urls = extract_urls(ticket_body)

    # ── Gate: only proceed for URL-flagging tickets ──────────────────────────
    if not is_url_flagging_ticket(subject, ticket_body, tags, urls):
        log.info("Ticket #%s is not a URL-flagging ticket — skipping", ticket_id)
        return jsonify({"status": "skipped", "reason": "not a url_flagging ticket"}), 200

    if not urls:
        log.info("No URLs found in ticket #%s — skipping", ticket_id)
        return jsonify({"status": "no_urls"}), 200

    if len(urls) > MAX_URLS_PER_TICKET:
        log.info("Ticket #%s has %d URLs — scanning first %d",
                 ticket_id, len(urls), MAX_URLS_PER_TICKET)
        urls = urls[:MAX_URLS_PER_TICKET]

    # ── Dedupe concurrent deliveries/retries for the same ticket ─────────────
    with _in_flight_lock:
        if str(ticket_id) in _in_flight:
            log.info("Ticket #%s already being processed — skipping duplicate", ticket_id)
            return jsonify({"status": "in_progress"}), 200
        _in_flight.add(str(ticket_id))

    # ── ACK now, scan in background (Zendesk webhooks time out in ~10s) ──────
    threading.Thread(
        target=process_ticket, args=(ticket_id, ticket_body, urls), daemon=True
    ).start()

    return jsonify({"status": "accepted", "urls_queued": urls}), 200


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "service": "Zendesk URL Threat Analyzer",
        "status": "running",
        "endpoints": {
            "health": "GET /health",
            "webhook": "POST /webhook/zendesk",
        },
    }), 200


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
