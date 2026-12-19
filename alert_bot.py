#!/usr/bin/env python3
"""
Cyber Alert Bot
---------------
Watches zero-day / critical vulnerability / patch / outage sources and pushes
alerts to Telegram, WhatsApp (Meta Cloud API or Twilio) and/or Microsoft Teams.

Sources:
  * CISA KEV (actively exploited vulnerabilities = zero-days in the wild)
  * NVD API 2.0 (new CRITICAL CVEs, patch / advisory links)
  * RSS: security news, vendor PSIRT / patch feeds, cloud status pages

Usage:
  python alert_bot.py                 # normal run (call every few minutes)
  python alert_bot.py --dry-run       # print alerts, send nothing, save nothing
  python alert_bot.py --seed          # mark everything current as "seen" (no alerts)
  python alert_bot.py --test-message  # send one test message to check delivery
"""
import argparse
import calendar
import datetime as dt
import hashlib
import html
import json
import os
import re
import sys
import time

import feedparser
import requests

ROOT = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(ROOT, "config.json")
STATE_PATH = os.path.join(ROOT, "state", "seen.json")
UA = "Mozilla/5.0 (cyber-alert-bot; +https://github.com)"
HTTP_TIMEOUT = 25
STATE_RETENTION_DAYS = 30  # every source is limited to <= 7 days old, so this is safe


# --------------------------------------------------------------------------- utils
def log(*a):
    print(f"[{dt.datetime.utcnow():%Y-%m-%d %H:%M:%S}Z]", *a, flush=True)


def load_dotenv(path=os.path.join(ROOT, ".env")):
    """Tiny .env loader (for cron/VPS use). Real env vars take precedence."""
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def env(name, default=""):
    # Unset GitHub secrets arrive as empty strings, so treat "" as "not set".
    return os.environ.get(name, "").strip() or default


def clean(text, limit=None):
    text = re.sub(r"<[^>]+>", " ", text or "")          # strip HTML
    text = re.sub(r"&nbsp;|&#160;", " ", text)
    text = re.sub(r"&amp;", "&", text)
    text = re.sub(r"\s+", " ", text).strip()
    if limit and len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


def contains_any(text, words, ignore_case=True):
    """Whole-word match (so 'RCE' doesn't match 'source'). Vendor names use exact case
    so 'iOS' doesn't match Cisco 'IOS XE'."""
    t = text or ""
    flags = re.I if ignore_case else 0
    return [w for w in words
            if re.search(r"(?<![A-Za-z0-9])" + re.escape(w) + r"(?![A-Za-z0-9])", t, flags)]


def http_get(url, **kw):
    headers = kw.pop("headers", {})
    headers.setdefault("User-Agent", UA)
    r = requests.get(url, headers=headers, timeout=HTTP_TIMEOUT, **kw)
    r.raise_for_status()
    return r


CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


class Alert:
    def __init__(self, uid, category, title, summary="", link="", patch="", urgent=False, source="",
                 product="", score=""):
        self.uid, self.category, self.title = uid, category, title
        self.summary, self.link, self.patch = summary, link, patch
        self.urgent, self.source = urgent, source
        self.product, self.score = product, score
        self.related = None  # for PATCH follow-ups: the earlier alert this fix belongs to

    ICONS = {"ZERO-DAY": "🚨", "CRITICAL CVE": "🔴", "PATCH": "🩹", "NEWS": "📰", "OUTAGE": "⚠️",
             "END OF SUPPORT": "🗓️"}
    LABELS = {"ZERO-DAY": "ZERO-DAY – hackers are already using this",
              "CRITICAL CVE": "CRITICAL SECURITY HOLE – no attacks seen yet",
              "OUTAGE": "OUTAGE – a service is down or having problems",
              "PATCH": "FIX AVAILABLE"}

    @property
    def cves(self):
        return sorted({c.upper() for c in CVE_RE.findall(f"{self.title} {self.summary} {self.link}")})

    def full_text(self, plain=None):
        """Message in everyday language. `plain` comes from explain(); falls back to basic wording."""
        plain = plain or fallback_explanation(self)
        label = self.LABELS.get(self.category, self.category)
        lines = [f"{self.ICONS.get(self.category, '🔔')} *{label}*", f"*{plain['headline']}*", ""]
        if self.category == "PATCH" and self.related:
            lines.append(f"↪️ This is the fix for the earlier alert: {self.related}")
            lines.append("")
        lines.append(f"❓ *What's going on:* {plain['what']}")
        if plain.get("who"):
            lines.append(f"👥 *Who should care:* {plain['who']}")
        if plain.get("risk"):
            lines.append(f"💥 *What could happen:* {plain['risk']}")
        steps = re.sub(r"\s+(?=\d\)\s)", "\n   ", plain["fix"].strip())  # one step per line
        lines.append(f"🛠️ *What to do:*\n   {steps}" if "\n" in steps else f"🛠️ *What to do:* {steps}")
        lines.append("")
        if self.link:
            lines.append(f"🔗 More details: {self.link}")
        tech = ", ".join(self.cves[:3])
        if self.score:
            tech = f"{tech} ({self.score})" if tech else self.score
        lines.append(f"ℹ️ Source: {self.source}" + (f" · Technical ID: {tech}" if tech else ""))
        return "\n".join(lines)


# --------------------------------------------------------------------------- plain English
PLAIN_PROMPT = """You turn security alerts into plain English for a busy person who is NOT technical.
Reply with JSON only, with these keys:
  "headline": what this is about in at most 12 simple words (name the product, no CVE numbers),
  "what": 1-2 short sentences on what the problem is, in everyday words,
  "who": 1 short sentence on who is affected (which product/version or which users),
  "risk": 1 short sentence on what could happen if ignored (for an outage: what stops working),
  "fix": 1-3 short, numbered, practical steps in everyday words.
Rules: no jargon. If a technical term is unavoidable, explain it in brackets, e.g. "RCE (attackers can run their own programs on it)".
Use only facts in the alert. If the alert gives no fix, say to install the latest update from the vendor and use the link for details.
For an outage the fix is usually: nothing to install, wait, check the status page, and tell affected users."""


def explain(alert, cfg):
    """Ask GitHub Models (free in GitHub Actions via GITHUB_TOKEN) for a plain-English version."""
    pc = cfg.get("plain_english", {})
    token = env("GITHUB_TOKEN") or env("GH_MODELS_TOKEN")
    if not pc.get("enabled", True) or not token:
        return None
    facts = (f"Type: {alert.category}\nProduct: {alert.product}\nTitle: {alert.title}\n"
             f"Details: {clean(alert.summary, 1500)}\nFix info: {clean(alert.patch, 500)}\n"
             f"Severity score: {alert.score}\nSource: {alert.source}")
    if alert.related:
        facts += f"\nThis is the fix for an earlier alert: {alert.related}"
    try:
        r = requests.post("https://models.github.ai/inference/chat/completions", timeout=40,
                          headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                          json={"model": pc.get("model", "openai/gpt-4o-mini"), "temperature": 0.2,
                                "response_format": {"type": "json_object"},
                                "messages": [{"role": "system", "content": PLAIN_PROMPT},
                                             {"role": "user", "content": facts}]})
        r.raise_for_status()
        text = r.json()["choices"][0]["message"]["content"]
        data = json.loads(re.search(r"\{.*\}", text, re.S).group(0))
        out = {k: clean(str(data.get(k, "")), 400) for k in ("headline", "what", "who", "risk", "fix")}
        if out["headline"] and out["what"] and out["fix"]:
            return out
    except Exception as e:
        log(f"Plain-English explanation failed, using basic wording: {e}")
    return None


def fallback_explanation(a):
    """Simple wording used when the AI explanation isn't available."""
    product = a.product or re.sub(r"\s*\[.*?\]\s*$", "", clean(a.title, 90))
    fix = clean(a.patch, 300) if a.patch and not a.patch.startswith("No patch") else \
        "Install the latest update from the vendor. The link below has the details."
    if a.category == "ZERO-DAY":
        return {"headline": f"Hackers are actively attacking {product}",
                "what": f"There is a security hole in {product}, and criminals are already using it to break in.",
                "who": f"Anyone using {product}.",
                "risk": "Attackers could get into the system, steal data or plant ransomware.",
                "fix": f"1) Check if you use {product}. 2) If yes, update it today. Vendor guidance: {fix}"}
    if a.category == "CRITICAL CVE":
        return {"headline": f"Serious security hole found in {product}",
                "what": f"A serious weakness was found in {product}. No attacks are reported yet.",
                "who": f"Anyone using {product}.",
                "risk": "If attackers find it first, they could take over the system.",
                "fix": f"1) Check if you use {product}. 2) Plan to update it soon. {fix}"}
    if a.category == "OUTAGE":
        return {"headline": clean(a.title, 90),
                "what": f"{a.source.replace(' Status', '').replace(' Health', '')} is having problems right now.",
                "who": "People and apps that depend on this service.",
                "risk": "Things that rely on it may be slow or not work until it's fixed.",
                "fix": "Nothing to install. Watch the status page, and let affected users know it's being fixed."}
    return {"headline": f"A fix is out: {clean(a.title, 80)}",
            "what": "The vendor has released an update that closes the security hole from the earlier alert.",
            "who": "Anyone using the affected product.",
            "risk": "Until you install it, the hole stays open.",
            "fix": "Install the update. The link below has the exact steps."}


# --------------------------------------------------------------------------- state
def load_state():
    if not os.path.exists(STATE_PATH):
        return None
    with open(STATE_PATH, encoding="utf-8") as f:
        return json.load(f)


def save_state(state):
    cutoff = time.time() - STATE_RETENTION_DAYS * 86400
    state["seen"] = {k: v for k, v in state["seen"].items() if v >= cutoff}
    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    with open(STATE_PATH, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=0, sort_keys=True)


# --------------------------------------------------------------------------- sources
def src_cisa_kev(cfg):
    """CISA Known Exploited Vulnerabilities = confirmed exploitation in the wild."""
    c = cfg["sources"]["cisa_kev"]
    if not c.get("enabled", True):
        return []
    data = http_get(c["url"]).json()
    cutoff = dt.date.today() - dt.timedelta(days=c.get("max_age_days", 7))
    out = []
    for v in data.get("vulnerabilities", []):
        try:
            added = dt.date.fromisoformat(v.get("dateAdded", "1970-01-01"))
        except ValueError:
            continue
        if added < cutoff:
            continue
        product = f"{v.get('vendorProject', '')} {v.get('product', '')}".strip()
        ransomware = " | Used in ransomware" if v.get("knownRansomwareCampaignUse") == "Known" else ""
        notes_links = [p.strip() for p in (v.get("notes") or "").split(";") if p.strip().startswith("http")]
        patch = v.get("requiredAction", "")
        if notes_links:
            patch += f" {notes_links[0]}"
        out.append(Alert(
            uid=f"kev:{v['cveID']}",
            category="ZERO-DAY",
            title=f"{v['cveID']} – {product}: {v.get('vulnerabilityName', '')}",
            summary=f"{v.get('shortDescription', '')} (Added to KEV {v.get('dateAdded')}, "
                    f"federal due date {v.get('dueDate')}{ransomware})",
            link=f"https://nvd.nist.gov/vuln/detail/{v['cveID']}",
            patch=patch,
            urgent=True,
            source="CISA KEV",
            product=product,
        ))
    return out


def src_nvd(cfg, vendors):
    """New CRITICAL CVEs from NVD (CVSS v3 and v4), with patch/advisory links."""
    c = cfg["sources"]["nvd"]
    if not c.get("enabled", True):
        return []
    now = dt.datetime.utcnow()
    start = now - dt.timedelta(hours=c.get("lookback_hours", 24))
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    headers = {}
    if env("NVD_API_KEY"):
        headers["apiKey"] = env("NVD_API_KEY")
    vulns = {}
    for sev_param in ("cvssV3Severity", "cvssV4Severity"):
        params = {"pubStartDate": start.strftime(fmt), "pubEndDate": now.strftime(fmt),
                  sev_param: "CRITICAL", "resultsPerPage": 200}
        try:
            data = http_get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                            params=params, headers=headers).json()
        except Exception as e:  # NVD is often slow/rate-limited; don't kill the run
            log(f"NVD ({sev_param}) failed: {e}")
            continue
        for item in data.get("vulnerabilities", []):
            vulns[item["cve"]["id"]] = item["cve"]
        if not env("NVD_API_KEY"):
            time.sleep(6)  # public rate limit: 5 requests / 30 s

    out = []
    for cve_id, cve in vulns.items():
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        score = ""
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            m = cve.get("metrics", {}).get(key)
            if m:
                score = f"CVSS {m[0]['cvssData'].get('baseScore')}"
                break
        refs = cve.get("references", [])
        patch_refs = [r["url"] for r in refs
                      if set(r.get("tags", [])) & {"Patch", "Vendor Advisory", "Mitigation"}]
        haystack = desc + " " + " ".join(r.get("url", "") for r in refs)
        matched = contains_any(haystack, vendors, ignore_case=False)
        exploited = bool(cve.get("cisaExploitAdd"))
        if c.get("require_vendor_match", True) and vendors and not matched and not exploited:
            continue
        out.append(Alert(
            uid=f"nvd:{cve_id}",
            category="ZERO-DAY" if exploited else "CRITICAL CVE",
            title=f"{cve_id} ({score}){' – ' + ', '.join(matched) if matched else ''}",
            summary=desc,
            link=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            patch=patch_refs[0] if patch_refs else "No patch link listed yet – check vendor advisory",
            urgent=exploited or bool(matched) or c.get("all_critical_urgent", False),
            source="NVD",
            product=", ".join(matched),
            score=score,
        ))
    return out


def entry_age_hours(e):
    t = e.get("published_parsed") or e.get("updated_parsed")
    if not t:
        return 0
    return (time.time() - calendar.timegm(t)) / 3600


def src_rss(cfg, vendors):
    out = []
    kw = cfg["keywords"]
    for feed in cfg["sources"]["rss"]:
        if not feed.get("enabled", True):
            continue
        try:
            raw = http_get(feed["url"]).content
            parsed = feedparser.parse(raw)
        except Exception as e:
            log(f"RSS '{feed['name']}' failed: {e}")
            continue
        for e in parsed.entries[: feed.get("max_items", 30)]:
            if entry_age_hours(e) > feed.get("max_age_hours", 72):
                continue
            title = clean(e.get("title", ""))
            summary = clean(e.get("summary", ""), 600)
            text = f"{title} {summary}"
            kind = feed["type"]
            exploited_hits = contains_any(text, kw["zero_day"])
            vendor_hits = contains_any(text, vendors, ignore_case=False)

            if kind == "news":
                # Only alert on news about zero-days / active exploitation / emergency patches
                if not exploited_hits and not contains_any(text, kw["critical"]):
                    continue
                category = "ZERO-DAY" if exploited_hits else "NEWS"
                urgent = bool(exploited_hits)
            elif kind == "patch":
                must = feed.get("keywords") or []
                if must and not contains_any(text, must) and not exploited_hits:
                    continue
                category = "ZERO-DAY" if exploited_hits else "PATCH"
                urgent = bool(exploited_hits) or feed.get("urgent", False)
            elif kind == "eol":
                must = feed.get("keywords") or kw.get("end_of_support", [])
                if not contains_any(text, must):
                    continue
                category = "END OF SUPPORT"
                urgent = feed.get("urgent", False)
            else:  # outage
                must = feed.get("keywords") or []
                if must and not contains_any(text, must):
                    continue
                # Skip maintenance notices and finished incidents (status-page update prefixes)
                if contains_any(title, ["resolved", "completed", "scheduled maintenance"]) or \
                        re.search(r"\b(Resolved|Completed|Scheduled|In progress|Postmortem) -", summary[:150]) or \
                        contains_any(text, ["scheduled maintenance"]):
                    continue
                category = "OUTAGE"
                urgent = feed.get("urgent", False)

            uid_base = e.get("id") or e.get("link") or title
            out.append(Alert(
                uid=f"rss:{feed['name']}:{hashlib.sha1(uid_base.encode()).hexdigest()[:16]}",
                category=category,
                title=title + (f" [{', '.join(vendor_hits)}]" if vendor_hits else ""),
                summary=summary,
                link=e.get("link", ""),
                urgent=urgent,
                source=feed["name"],
                product=", ".join(vendor_hits),
            ))
    return out


def src_endoflife(cfg):
    """End-of-support countdowns for products you run (endoflife.date, free API)."""
    c = cfg["sources"].get("endoflife", {})
    if not c.get("enabled", False):
        return []
    warn = sorted(c.get("warn_days", [180, 90, 30, 7]), reverse=True)
    today = dt.date.today()
    out = []
    for product in c.get("products", []):
        try:
            data = http_get(f"https://endoflife.date/api/v1/products/{product}/").json()["result"]
        except Exception as e:
            log(f"endoflife '{product}' failed: {e}")
            continue
        label = data.get("label", product)
        link = data.get("links", {}).get("html", f"https://endoflife.date/{product}")
        for rel in data.get("releases", []):
            eol = rel.get("eolFrom")
            if not isinstance(eol, str):
                continue
            try:
                eol_date = dt.date.fromisoformat(eol[:10])
            except ValueError:
                continue
            days = (eol_date - today).days
            if -7 <= days < 0:
                stage, text = 0, f"reached end of support on {eol_date:%d %b %Y}"
            elif 0 <= days <= warn[0]:
                stage = min(w for w in warn if days <= w)  # tightest threshold crossed
                text = f"ends support in {days} day(s), on {eol_date:%d %b %Y}"
            else:
                continue
            out.append(Alert(
                uid=f"eol:{product}:{rel.get('name')}:{stage}",
                category="END OF SUPPORT",
                title=f"{label} {rel.get('label') or rel.get('name')} {text}",
                summary="No more security patches after this date. Plan the upgrade.",
                link=link,
                urgent=days <= c.get("urgent_days", 7),
                source="endoflife.date",
            ))
    return out


def src_m365(cfg):
    """Microsoft 365 service health incidents + retirement notices for YOUR tenant (Graph API)."""
    c = cfg["sources"].get("m365", {})
    tenant, cid, secret = env("M365_TENANT_ID"), env("M365_CLIENT_ID"), env("M365_CLIENT_SECRET")
    if not c.get("enabled", True) or not (tenant and cid and secret):
        return []
    tok = requests.post(f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token", timeout=HTTP_TIMEOUT,
                        data={"grant_type": "client_credentials", "client_id": cid, "client_secret": secret,
                              "scope": "https://graph.microsoft.com/.default"})
    tok.raise_for_status()
    h = {"Authorization": f"Bearer {tok.json()['access_token']}"}
    base = "https://graph.microsoft.com/v1.0/admin/serviceAnnouncement"
    out = []
    try:
        issues = requests.get(f"{base}/issues?$filter=isResolved eq false", headers=h, timeout=HTTP_TIMEOUT)
        issues.raise_for_status()
        for i in issues.json().get("value", []):
            incident = i.get("classification") == "incident"
            out.append(Alert(
                uid=f"m365:{i['id']}",
                category="OUTAGE",
                title=f"Microsoft 365 – {i.get('service', '')}: {i.get('title', '')} ({i['id']})",
                summary=f"{'Incident' if incident else 'Advisory'} – {i.get('impactDescription', '')}",
                link="https://admin.microsoft.com/#/servicehealth",
                urgent=incident,
                source="M365 Service Health",
            ))
    except Exception as e:
        log(f"M365 issues failed: {e}")
    if c.get("retirements", True):
        try:
            since = (dt.datetime.utcnow() - dt.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
            msgs = requests.get(f"{base}/messages?$filter=lastModifiedDateTime ge {since}",
                                headers=h, timeout=HTTP_TIMEOUT)
            msgs.raise_for_status()
            words = cfg["keywords"].get("end_of_support", [])
            for m in msgs.json().get("value", []):
                tags = " ".join(m.get("tags") or [])
                if "Retirement" not in tags and not contains_any(m.get("title", ""), words):
                    continue
                out.append(Alert(
                    uid=f"m365msg:{m['id']}",
                    category="END OF SUPPORT",
                    title=f"Microsoft 365 ({', '.join(m.get('services') or [])}): {m.get('title', '')} ({m['id']})",
                    summary=f"Act by: {(m.get('actionRequiredByDateTime') or 'n/a')[:10]}",
                    link=f"https://admin.microsoft.com/#/MessageCenter/:/messages/{m['id']}",
                    urgent=False,
                    source="M365 Message Center",
                ))
        except Exception as e:
            log(f"M365 messages failed: {e}")
    return out


# --------------------------------------------------------------------------- senders
def whatsapp_recipients():
    return [n.strip() for n in env("WHATSAPP_TO").split(",") if n.strip()]


def send_meta(text):
    """Meta WhatsApp Cloud API. Uses an approved template unless META_MODE=text."""
    token, phone_id = env("META_TOKEN"), env("META_PHONE_NUMBER_ID")
    version = env("META_API_VERSION", "v23.0")
    url = f"https://graph.facebook.com/{version}/{phone_id}/messages"
    mode = env("META_MODE", "template")
    ok = True
    for to in whatsapp_recipients():
        if mode == "text":
            payload = {"messaging_product": "whatsapp", "to": to, "type": "text",
                       "text": {"body": text[:4000], "preview_url": False}}
        else:
            # Template variables may not contain newlines/tabs or 4+ spaces in a row.
            param = re.sub(r"\s{2,}", " ", text.replace("\n", " | "))[:900]
            payload = {"messaging_product": "whatsapp", "to": to, "type": "template",
                       "template": {"name": env("META_TEMPLATE_NAME", "security_alert"),
                                    "language": {"code": env("META_TEMPLATE_LANG", "en")},
                                    "components": [{"type": "body",
                                                    "parameters": [{"type": "text", "text": param}]}]}}
        r = requests.post(url, json=payload, timeout=HTTP_TIMEOUT,
                          headers={"Authorization": f"Bearer {token}"})
        if r.status_code >= 300:
            log(f"Meta WhatsApp error for {to}: {r.status_code} {r.text[:300]}")
            ok = False
    return ok


def send_twilio(text):
    sid, tok = env("TWILIO_ACCOUNT_SID"), env("TWILIO_AUTH_TOKEN")
    sender = env("TWILIO_WHATSAPP_FROM", "whatsapp:+14155238886")  # sandbox number
    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
    ok = True
    for to in whatsapp_recipients():
        data = {"From": sender, "To": to if to.startswith("whatsapp:") else f"whatsapp:{to}"}
        if env("TWILIO_CONTENT_SID"):  # approved template (needed outside the 24h window)
            data["ContentSid"] = env("TWILIO_CONTENT_SID")
            data["ContentVariables"] = json.dumps(
                {"1": re.sub(r"\s{2,}", " ", text.replace("\n", " | "))[:900]})
        else:
            data["Body"] = text[:1550]
        r = requests.post(url, data=data, auth=(sid, tok), timeout=HTTP_TIMEOUT)
        if r.status_code >= 300:
            log(f"Twilio error for {to}: {r.status_code} {r.text[:300]}")
            ok = False
    return ok


def send_telegram(text, reply_to=None):
    """Telegram bot message (free). *bold* markers become HTML bold.
    reply_to = {chat_id: message_id} makes the message a reply to an earlier alert.
    Returns (ok, {chat_id: message_id of the new message})."""
    token, chat_ids = env("TELEGRAM_BOT_TOKEN"), env("TELEGRAM_CHAT_ID")
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    body = re.sub(r"\*(.+?)\*", r"<b>\1</b>", html.escape(text[:3900], quote=False))
    ok, sent = True, {}
    for chat_id in [c.strip() for c in chat_ids.split(",") if c.strip()]:
        payload = {"chat_id": chat_id, "text": body, "parse_mode": "HTML",
                   "disable_web_page_preview": True}
        if reply_to and reply_to.get(chat_id):
            payload["reply_parameters"] = {"message_id": reply_to[chat_id],
                                           "allow_sending_without_reply": True}
        r = requests.post(url, timeout=HTTP_TIMEOUT, json=payload)
        if r.status_code >= 300:
            log(f"Telegram error for {chat_id}: {r.status_code} {r.text[:300]}")
            ok = False
        else:
            sent[chat_id] = r.json().get("result", {}).get("message_id")
    return ok, sent


def send_teams(text):
    """Teams 'Workflows' webhook (Post to a channel when a webhook request is received)."""
    url = env("TEAMS_WEBHOOK_URL")
    if not url:
        return True
    card = {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard", "version": "1.4",
                    "body": [{"type": "TextBlock", "text": text.replace("\n", "\n\n"), "wrap": True}]}}]}
    r = requests.post(url, json=card, timeout=HTTP_TIMEOUT)
    if r.status_code >= 300:
        log(f"Teams error: {r.status_code} {r.text[:300]}")
        return False
    return True


def deliver(text, dry_run=False, reply_to=None, sent_ids=None):
    """Send to every configured channel. Telegram message ids are written into sent_ids."""
    if dry_run:
        print("\n----- WOULD SEND" + (" (as a reply)" if reply_to else "") + " -----\n"
              + text + "\n----------------------")
        return True
    provider = env("WHATSAPP_PROVIDER", "meta").lower()
    ok_wa = True
    if whatsapp_recipients():
        ok_wa = send_twilio(text) if provider == "twilio" else send_meta(text)
    ok_tg = True
    if env("TELEGRAM_BOT_TOKEN") and env("TELEGRAM_CHAT_ID"):
        ok_tg, ids = send_telegram(text, reply_to)
        if sent_ids is not None:
            sent_ids.update(ids)
    ok_teams = send_teams(text)
    return ok_wa and ok_tg and ok_teams  # retry next run if any channel failed


# --------------------------------------------------------------------------- main
def collect(cfg):
    vendors = cfg.get("watch_vendors", [])
    alerts = []
    for name, fn in (("CISA KEV", lambda: src_cisa_kev(cfg)),
                     ("NVD", lambda: src_nvd(cfg, vendors)),
                     ("RSS", lambda: src_rss(cfg, vendors)),
                     ("End of support", lambda: src_endoflife(cfg)),
                     ("Microsoft 365", lambda: src_m365(cfg))):
        try:
            got = fn()
            log(f"{name}: {len(got)} candidate alerts")
            alerts.extend(got)
        except Exception as e:
            log(f"{name} failed: {e}")
    # de-duplicate the same CVE coming from KEV and NVD (keep KEV)
    seen_cves, unique = set(), []
    for a in sorted(alerts, key=lambda x: 0 if x.uid.startswith("kev:") else 1):
        cve = re.search(r"CVE-\d{4}-\d+", a.title)
        key = cve.group(0) if cve and a.uid.split(":")[0] in ("kev", "nvd") else a.uid
        if key in seen_cves:
            continue
        seen_cves.add(key)
        unique.append(a)
    return unique


def configured_sources(cfg):
    """Names of every source currently switched on (matches Alert.source)."""
    s = cfg["sources"]
    names = []
    if s["cisa_kev"].get("enabled", True):
        names.append("CISA KEV")
    if s["nvd"].get("enabled", True):
        names.append("NVD")
    names += [f["name"] for f in s["rss"] if f.get("enabled", True)]
    if s.get("endoflife", {}).get("enabled", False):
        names.append("endoflife.date")
    if s.get("m365", {}).get("enabled", True) and env("M365_TENANT_ID") and env("M365_CLIENT_ID") \
            and env("M365_CLIENT_SECRET"):
        names += ["M365 Service Health", "M365 Message Center"]
    return sorted(names)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--seed", action="store_true")
    ap.add_argument("--test-message", action="store_true")
    ap.add_argument("--preview", action="store_true")
    args = ap.parse_args()

    load_dotenv()
    with open(CONFIG_PATH, encoding="utf-8") as f:
        cfg = json.load(f)

    if args.test_message:
        ok = deliver("✅ Cyber Alert Bot test message – delivery works.", args.dry_run)
        sys.exit(0 if ok else 1)

    send_cats = set(cfg.get("send_categories", ["ZERO-DAY", "CRITICAL CVE", "OUTAGE"]))

    if args.preview:
        # Send one real recent item per message type so you can see the format.
        # Does not touch state, so normal alerting is unaffected.
        alerts = collect(cfg)
        picked, cats = [], set()
        for a in alerts:
            if a.category in send_cats | {"PATCH"} and a.category not in cats:
                cats.add(a.category)
                picked.append(a)
        deliver(f"👀 PREVIEW – {len(picked)} sample alert(s) built from real recent items "
                f"(one per type). Real alerts don't have this header.", args.dry_run)
        for a in picked:
            if a.category == "PATCH":
                a.related = "(sample) the zero-day / critical alert this fix belongs to"
            deliver(a.full_text(explain(a, cfg)), args.dry_run)
        return

    state = load_state()
    first_run = state is None
    state = state or {"seen": {}}
    alerts = collect(cfg)
    new = [a for a in alerts if a.uid not in state["seen"]]
    log(f"{len(alerts)} total, {len(new)} new")

    now = time.time()
    if args.seed or first_run:
        # First run: don't flood the phone with everything from the past week.
        for a in new:
            state["seen"][a.uid] = now
        state["known_sources"] = configured_sources(cfg)
        if not args.dry_run:
            save_state(state)
            deliver(f"✅ Cyber Alert Bot is live. Watching {len(alerts)} recent items; "
                    f"you'll get alerts for anything new from now on.")
        log("Seeded state; no alerts sent.")
        return

    # A source seen for the first time (e.g. just added to config) is seeded silently,
    # so adding a feed doesn't flood you with its back catalogue.
    configured = configured_sources(cfg)
    if "known_sources" not in state:          # upgrade from an older version: quiet re-seed once
        fresh = set(configured)
    else:
        fresh = set(configured) - set(state["known_sources"])
    if fresh:
        for a in new:
            if a.source in fresh:
                state["seen"][a.uid] = now
        new = [a for a in new if a.source not in fresh]
        log(f"New source(s) seeded silently: {', '.join(sorted(fresh))}")
    state["known_sources"] = sorted(set(state.get("known_sources", [])) | set(configured))

    # CVEs we've already alerted on: {CVE: {"ts", "title", "tg": {chat_id: message_id}}}.
    # Patch messages are only sent when they fix one of these, as a reply to that alert.
    if "alerted" not in state:  # upgrade: treat CVEs sent before this version as alerted
        state["alerted"] = {uid.split(":", 1)[1].upper(): {"ts": ts, "title": uid.split(":", 1)[1].upper(), "tg": {}}
                            for uid, ts in state["seen"].items() if uid.startswith(("kev:", "nvd:"))}
    alerted = state["alerted"]

    max_urgent = cfg.get("max_urgent_per_run", 8)
    to_send = [a for a in new if a.urgent and a.category in send_cats]
    patches = [a for a in new if a.category == "PATCH"]
    for a in new:  # everything else (news round-up, end of support, minor items) is dropped
        if a not in to_send and a not in patches:
            state["seen"][a.uid] = now

    sent = 0
    for a in to_send:
        # Same story from a second site (news/advisory) about a CVE we already alerted on: skip it.
        if a.source not in ("CISA KEV", "NVD") and a.cves and all(c in alerted for c in a.cves):
            state["seen"][a.uid] = now
            continue
        if sent >= max_urgent:
            break  # the rest stay unseen and go out next run
        plain = explain(a, cfg)
        ids = {}
        if deliver(a.full_text(plain), args.dry_run, sent_ids=ids):
            state["seen"][a.uid] = now
            sent += 1
            headline = (plain or fallback_explanation(a))["headline"]
            for c in a.cves:
                alerted[c] = {"ts": now, "title": headline, "tg": ids}

    if cfg.get("patch_followups", True):
        for p in patches:
            hits = [c for c in p.cves if c in alerted]
            if not hits:
                continue  # not tied to one of our alerts (yet): stay unseen, re-checked next run
            rec = alerted[hits[0]]
            p.related = f"{rec['title']} ({', '.join(hits[:3])})"
            if deliver(p.full_text(explain(p, cfg)), args.dry_run, reply_to=rec.get("tg")):
                state["seen"][p.uid] = now

    cutoff = now - cfg.get("patch_followup_days", 30) * 86400
    state["alerted"] = {k: v for k, v in alerted.items() if v["ts"] >= cutoff}
    if not args.dry_run:
        save_state(state)


if __name__ == "__main__":
    main()
