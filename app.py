"""
Zendesk → VirusTotal + ThreatYeti URL Threat Analysis Webhook
--------------------------------------------------------------
Receives a Zendesk webhook, detects whether the ticket is a URL-flagging
submission, extracts URLs, scans them in parallel with VirusTotal and
ThreatYeti (Pulsedive), then posts a combined threat report as a Zendesk
internal note.

Required environment variables (set in .env):
  ZENDESK_SUBDOMAIN      e.g. "conceal"
  ZENDESK_EMAIL          agent email used for API auth
  ZENDESK_API_TOKEN      Zendesk API token
  VIRUSTOTAL_API_KEY     VirusTotal v3 API key
  THRETYETI_API_KEY      ThreatYeti / Pulsedive API key
  WEBHOOK_SECRET         shared secret to verify Zendesk webhook signatures (optional but recommended)
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import re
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
THRETYETI_API_KEY  = os.environ["THRETYETI_API_KEY"]
WEBHOOK_SECRET     = os.getenv("WEBHOOK_SECRET", "")

ZENDESK_BASE = f"https://{ZENDESK_SUBDOMAIN}.zendesk.com/api/v2"
ZENDESK_AUTH = (f"{ZENDESK_EMAIL}/token", ZENDESK_API_TOKEN)
VT_BASE      = "https://www.virustotal.com/api/v3"
VT_HEADERS   = {"x-apikey": VIRUSTOTAL_API_KEY, "Accept": "application/json"}
PD_BASE      = "https://pulsedive.com/api"

# Keywords that signal a ticket is about flagging a suspicious URL.
# Tickets matching ANY of these (in subject or body) trigger the scan.
URL_FLAG_KEYWORDS = [
    # Generic security terms
    "suspicious", "phishing", "malicious", "malware", "threat", "unsafe",
    "harmful", "dangerous", "scam", "spam", "fraud", "ransom", "exploit",
    "flagg", "flag this", "report url", "report link", "blocked", "blocked url",
    "suspicious url", "suspicious link", "bad link", "bad url",
    # ConcealBrowse ticket format identifiers
    "was flagged by", "false-positive", "false positive",
    "device_intervention", "url type:", "engine intervention",
    "action: block", "detectedby", "score:",
]

# Zendesk tags that also trigger the scan (set on the ticket by the customer
# or an agent, or via a Zendesk trigger).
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

def _verify_signature(raw_body: bytes, signature_header: Optional[str]) -> bool:
    if not WEBHOOK_SECRET:
        return True
    if not signature_header:
        log.warning("Missing webhook signature header")
        return False
    expected = hmac.new(WEBHOOK_SECRET.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)


# ---------------------------------------------------------------------------
# Ticket classification
# ---------------------------------------------------------------------------

def is_url_flagging_ticket(subject: str, body: str, tags: list[str]) -> bool:
    """
    Return True if this ticket looks like a customer flagging a suspicious URL.

    Checks (in order):
      1. Explicit Zendesk tag match
      2. Keyword match in subject (high signal)
      3. Keyword match in body (lower signal, requires URL also present)
    """
    # 1. Tag match — most reliable signal
    if URL_FLAG_TAGS.intersection(set(tags)):
        log.info("Ticket classified as URL-flagging via tag match")
        return True

    combined = f"{subject} {body}".lower()

    # 2 & 3. Keyword match
    for kw in URL_FLAG_KEYWORDS:
        if kw in combined:
            log.info("Ticket classified as URL-flagging via keyword '%s'", kw)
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


# ---------------------------------------------------------------------------
# VirusTotal
# ---------------------------------------------------------------------------

def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def analyze_url_virustotal(url: str) -> dict:
    url_id = _vt_url_id(url)
    r = requests.get(f"{VT_BASE}/urls/{url_id}", headers=VT_HEADERS, timeout=15)

    if r.status_code == 404:
        submit = requests.post(
            f"{VT_BASE}/urls", headers=VT_HEADERS, data={"url": url}, timeout=15
        )
        submit.raise_for_status()
        analysis_id = submit.json()["data"]["id"]

        for _ in range(10):
            time.sleep(3)
            poll = requests.get(
                f"{VT_BASE}/analyses/{analysis_id}", headers=VT_HEADERS, timeout=15
            )
            poll.raise_for_status()
            poll_data = poll.json()["data"]
            if poll_data["attributes"]["status"] == "completed":
                return _vt_build_result(url, poll_data["attributes"]["stats"], url_id)
        raise TimeoutError(f"VirusTotal timed out for {url}")

    r.raise_for_status()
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

# Risk level ordering for verdict mapping
_PD_RISK_ORDER = ["unknown", "none", "very low", "low", "medium", "high", "critical"]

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


def analyze_url_thretyeti(url: str) -> dict:
    """
    Look up the URL on Pulsedive. If not found, submit for scanning and poll.
    Returns a standardised result dict.
    """
    params_base = {"key": THRETYETI_API_KEY}

    # Step 1: Try existing indicator lookup
    r = requests.get(
        f"{PD_BASE}/indicator.php",
        params={**params_base, "indicator": url},
        timeout=15,
    )

    if r.status_code == 200:
        data   = r.json()
        risk   = data.get("risk", "unknown")
        iid    = data.get("iid")
        return _pd_build_result(url, risk, data.get("riskfactors", []),
                                data.get("threats", []), data.get("feeds", []), iid)

    # Step 2: Not found — submit for scan
    submit = requests.get(
        f"{PD_BASE}/analyze.php",
        params={**params_base, "value": url, "probe": 0},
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
        if poll_data.get("status") == "done":
            data = poll_data.get("data", {})
            risk = data.get("risk", "unknown")
            iid  = data.get("iid")
            return _pd_build_result(url, risk, data.get("riskfactors", []),
                                    data.get("threats", []), data.get("feeds", []), iid)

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
    Returns { "url": ..., "vt": {...}, "ty": {...} }
    """
    results = {"url": url, "vt": None, "ty": None, "errors": []}

    with ThreadPoolExecutor(max_workers=2) as ex:
        futures = {
            ex.submit(analyze_url_virustotal, url): "vt",
            ex.submit(analyze_url_thretyeti,  url): "ty",
        }
        for future in as_completed(futures):
            key = futures[future]
            try:
                results[key] = future.result()
            except Exception as exc:
                log.error("  [%s] failed for %s: %s", key.upper(), url, exc)
                results["errors"].append(f"{key.upper()}: {exc}")

    return results


# ---------------------------------------------------------------------------
# Build Zendesk note
# ---------------------------------------------------------------------------
_SEVERITY_ORDER = {"🔴 MALICIOUS": 0, "🟠 SUSPICIOUS": 1, "⚪ UNKNOWN": 2, "🟢 CLEAN": 3}

def _worst_verdict(*verdicts) -> str:
    return min((v for v in verdicts if v), key=lambda v: _SEVERITY_ORDER.get(v, 99))


# Patterns to pull context fields out of ConcealBrowse ticket bodies
_CONCEAL_FIELDS = {
    "Reporter":  re.compile(r"flagged by\s+(\S+@\S+)", re.IGNORECASE),
    "Tenant":    re.compile(r"in tenant\s+(.+?)\s*\(", re.IGNORECASE),
    "Device":    re.compile(r"Device:\s*(.+?)\s*\(", re.IGNORECASE),
    "Score":     re.compile(r"Score:\s*(\d+)", re.IGNORECASE),
    "Action":    re.compile(r"Action:\s*(\w+)", re.IGNORECASE),
    "URL Type":  re.compile(r"URL Type:\s*(\S+)", re.IGNORECASE),
}

def _extract_conceal_context(body: str) -> dict:
    ctx = {}
    for label, pattern in _CONCEAL_FIELDS.items():
        m = pattern.search(body)
        if m:
            ctx[label] = m.group(1).strip()
    return ctx


def build_note(scan_results: list[dict], ticket_id: int, ticket_body: str = "") -> str:
    lines = [
        f"## 🔍 Automated URL Threat Analysis — Ticket #{ticket_id}",
        "",
        "URLs found in this ticket were scanned against **VirusTotal** and **ThreatYeti (Pulsedive)**.",
        "",
    ]

    # If this is a ConcealBrowse ticket, surface the key context fields
    ctx = _extract_conceal_context(ticket_body)
    if ctx:
        lines.append("**ConcealBrowse context:**")
        for k, v in ctx.items():
            lines.append(f"- {k}: `{v}`")
        lines.append("")

    lines += ["---", ""]

    overall_worst = "🟢 CLEAN"

    for sr in scan_results:
        url = sr["url"]
        vt  = sr.get("vt")
        ty  = sr.get("ty")

        vt_verdict = vt["verdict"] if vt else "⚠️ SCAN ERROR"
        ty_verdict = ty["verdict"] if ty else "⚠️ SCAN ERROR"
        combined   = _worst_verdict(vt_verdict, ty_verdict)
        overall_worst = _worst_verdict(overall_worst, combined)

        lines += [
            f"### {combined} — `{url}`",
            "",
            f"| Source | Verdict | Detail | Report |",
            f"|--------|---------|--------|--------|",
        ]

        if vt:
            lines.append(
                f"| VirusTotal | {vt['verdict']} | {vt['detail']} | [View]({vt['permalink']}) |"
            )
        else:
            lines.append(f"| VirusTotal | ⚠️ Error | {'  '.join(sr['errors'])} | — |")

        if ty:
            lines.append(
                f"| ThreatYeti | {ty['verdict']} | {ty['detail']} | [View]({ty['permalink']}) |"
            )
        else:
            lines.append(f"| ThreatYeti | ⚠️ Error | {'  '.join(sr['errors'])} | — |")

        lines.append("")

    lines += ["---", ""]

    if "🔴" in overall_worst:
        lines.append("⚠️ **One or more URLs are MALICIOUS. Recommend immediate action.**")
    elif "🟠" in overall_worst:
        lines.append("⚠️ **One or more URLs are SUSPICIOUS. Manual review recommended.**")
    else:
        lines.append("✅ All scanned URLs appear clean across both sources.")

    lines += ["", "_— Automated scan by ConcealBrowse Threat Bot_"]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Post internal note to Zendesk
# ---------------------------------------------------------------------------

def post_internal_note(ticket_id: int, body: str):
    payload = {
        "ticket": {
            "comment": {"body": body, "public": False},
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


# ---------------------------------------------------------------------------
# Webhook endpoint
# ---------------------------------------------------------------------------

@app.route("/webhook/zendesk", methods=["POST"])
def zendesk_webhook():
    raw_body = request.get_data()

    sig = request.headers.get("X-Zendesk-Webhook-Signature")
    if not _verify_signature(raw_body, sig):
        log.warning("Signature verification failed")
        abort(401)

    try:
        payload = json.loads(raw_body)
    except json.JSONDecodeError:
        abort(400)

    ticket_id   = payload.get("ticket_id")
    ticket_body = payload.get("ticket_body", "")
    subject     = payload.get("ticket_subject", "")
    tags        = payload.get("ticket_tags", [])   # list of strings

    if not ticket_id:
        log.error("Payload missing ticket_id: %s", payload)
        abort(400)

    log.info("Ticket #%s received — subject: %s | tags: %s", ticket_id, subject, tags)

    # ── Gate: only proceed for URL-flagging tickets ──────────────────────────
    if not is_url_flagging_ticket(subject, ticket_body, tags):
        log.info("Ticket #%s is not a URL-flagging ticket — skipping", ticket_id)
        return jsonify({"status": "skipped", "reason": "not a url_flagging ticket"}), 200

    urls = extract_urls(ticket_body)
    if not urls:
        log.info("No URLs found in ticket #%s — skipping", ticket_id)
        return jsonify({"status": "no_urls"}), 200

    log.info("Scanning %d URL(s) from ticket #%s: %s", len(urls), ticket_id, urls)

    scan_results = [scan_url(url) for url in urls]

    note = build_note(scan_results, ticket_id, ticket_body)
    post_internal_note(ticket_id, note)

    scanned = [sr["url"] for sr in scan_results]
    errors  = [e for sr in scan_results for e in sr.get("errors", [])]
    return jsonify({"status": "ok", "urls_scanned": scanned, "errors": errors}), 200


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
