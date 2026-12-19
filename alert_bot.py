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


def cvss_from_nvd(cve_id):
    """Look up the CVSS score of one CVE (used for KEV alerts, which have no score). '' on failure."""
    try:
        headers = {"apiKey": env("NVD_API_KEY")} if env("NVD_API_KEY") else {}
        data = http_get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                        params={"cveId": cve_id}, headers=headers).json()
        metrics = data["vulnerabilities"][0]["cve"].get("metrics", {})
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            if metrics.get(key):
                return f"CVSS {metrics[key][0]['cvssData'].get('baseScore')}"
    except Exception as e:
        log(f"CVSS lookup for {cve_id} failed: {e}")
    return ""


def outage_severity(text):
    """Status pages don't give a score, so read the wording they use."""
    t = text.lower()
    if re.search(r"major outage|full outage|complete outage|unavailable|is down|service disruption", t):
        level = "Major outage"
    elif re.search(r"partial outage|some customers|subset|intermittent|multiple regions|elevated error|errors", t):
        level = "Partial outage"
    elif re.search(r"degraded|latency|slow|delay", t):
        level = "Degraded performance"
    else:
        level = "Service issue"
    status = next((w.title() for w in ("investigating", "identified", "monitoring", "mitigated")
                   if w in t), "")
    return f"{level} · {status}" if status else level


def severity_word(score):
    m = re.search(r"[\d.]+", score or "")
    if not m:
        return ""
    s = float(m.group(0))
    return "Critical" if s >= 9 else "High" if s >= 7 else "Medium" if s >= 4 else "Low"


class Alert:
    def __init__(self, uid, category, title, summary="", link="", patch="", urgent=False, source="",
                 product="", score="", advisory="", deadline=""):
        self.uid, self.category, self.title = uid, category, title
        self.summary, self.link, self.patch = summary, link, patch
        self.urgent, self.source = urgent, source
        self.product, self.score = product, score
        self.advisory, self.deadline = advisory, deadline  # vendor advisory link, CISA due date
        self.related = None  # for PATCH follow-ups: the earlier alert this fix belongs to
        self.inherited_severity = ""  # for PATCH follow-ups: that alert's severity line
        self.related_date = ""  # for PATCH follow-ups: when that alert was sent
        self.inherited_affected = ""  # for PATCH follow-ups: what that alert said is affected
        self.inherited_bug = ""  # for PATCH follow-ups: that alert's description of the bug

    ICONS = {"ZERO-DAY": "🚨", "CRITICAL CVE": "🔴", "PATCH": "🩹", "NEWS": "📰", "OUTAGE": "⚠️",
             "END OF SUPPORT": "🗓️"}

    @property
    def cves(self):
        return sorted({c.upper() for c in CVE_RE.findall(f"{self.title} {self.summary} {self.link}")})

    def label(self):
        if self.category == "ZERO-DAY":
            return "ZERO-DAY – actively exploited"
        if self.category == "CRITICAL CVE":
            cvss = f" ({self.score})" if self.score else ""
            return f"CRITICAL CVE{cvss} – no exploitation seen yet"
        if self.category == "OUTAGE":
            service = self.product or re.sub(r"\s*(Status|Health)$", "", self.source)
            return f"OUTAGE – {service}"
        if self.category == "PATCH":
            return "PATCH RELEASED"
        return self.category

    def severity_line(self):
        """Severity line for every alert except critical CVEs (the label already says it, with the CVSS)."""
        if self.category == "CRITICAL CVE":
            return ""
        if self.category == "OUTAGE":
            return outage_severity(f"{self.title} {self.summary}")
        if self.category == "PATCH":
            # same severity as the alert this fix belongs to
            return f"{self.inherited_severity} (same as the original alert)" if self.inherited_severity \
                else "Same as the original alert"
        parts = [p for p in (severity_word(self.score), self.score) if p]
        if not parts:
            parts.append("CVSS not published yet")
        if self.source == "CISA KEV":
            parts.append("Listed in CISA KEV")
        elif self.category == "ZERO-DAY":
            parts.append("Actively exploited")
        elif self.category == "CRITICAL CVE":
            parts.append("No public exploit yet")
        return " · ".join(parts)

    def full_text(self, msg=None):
        """The Telegram message. `msg` comes from explain(); falls back to basic wording."""
        msg = msg or fallback_explanation(self)
        title = msg["headline"]
        if self.category == "PATCH" and self.cves:
            product = self.product or re.sub(r"\s*\[.*?\]\s*$", "", CVE_RE.sub("", self.title)).strip(" –-:()")
            title = f"{short(product, 70)} – fix for {', '.join(self.cves[:2])}"
        if self.cves and self.category in ("ZERO-DAY", "CRITICAL CVE") and self.cves[0] not in title:
            title += f" ({', '.join(self.cves[:2])})"
        lines = [f"{self.ICONS.get(self.category, '🔔')} *{self.label()}*", f"*{title}*"]
        if self.category == "PATCH":
            # same order as the other alerts: Severity, Affected, then when we alerted (CVE is only in the title)
            lines.append(f"*Severity:* {self.inherited_severity or 'Not scored yet'}")
            affected = self.inherited_affected or msg.get("affected")
            if affected:
                lines.append(f"🎯 *Affected:* {affected}")
            if self.related_date:
                lines.append(f"📅 *Alerted on:* {self.related_date}")
        else:
            if self.severity_line():
                lines.append(f"*Severity:* {self.severity_line()}")
            if msg.get("affected"):
                lines.append(f"🎯 *Affected:* {msg['affected']}")  # right below severity
        lines.append("")

        if self.category == "OUTAGE":
            sections = [("🔍", "Status", msg.get("vulnerability")), ("🛠️", "Action", msg.get("remediation"))]
        elif self.category == "PATCH":
            bug = CVE_RE.sub("", msg.get("vulnerability") or "").replace("()", "")
            bug = re.sub(r"\s+([.,])", r"\1", re.sub(r"\s{2,}", " ", bug)).strip()
            sections = [("🐞", "Bug it fixes", bug), ("🛠️", "Action", msg.get("remediation"))]
        else:
            sections = [("🔍", "Vulnerability", msg.get("vulnerability")),
                        ("💥", "Impact", msg.get("impact")), ("🛠️", "Remediation", msg.get("remediation"))]
        for icon, name, value in sections:
            if not value:
                continue
            if isinstance(value, list):
                steps = "\n".join(f" {i}) {re.sub(r'^\s*\d+[.)]\s*', '', s)}" for i, s in enumerate(value, 1))
                lines.append(f"{icon} *{name}:*\n{steps}")
            else:
                lines.append(f"{icon} *{name}:* {value}")
            lines.append("")

        advisory = self.advisory or self.link
        if advisory:
            lines.append(f"🔗 Advisory: {advisory}")
        if self.deadline:
            try:
                due = dt.date.fromisoformat(self.deadline).strftime("%d %b %Y")
            except ValueError:
                due = self.deadline
            lines.append(f"⏰ CISA deadline: {due}")
        lines.append(f"ℹ️ Source: {self.source}")
        return "\n".join(lines).strip()


# --------------------------------------------------------------------------- message writing
STYLE_PROMPT = """You write security alerts for an IT/security person whose first language is not English.
Write in short, simple English sentences. Do not use idioms or fancy words
(for example: booby-trapped, malformed, crafted, deserialization, heap overflow, leverage, threat actor).
Instead, say plainly what the bug lets an attacker do.
Write each idea in simple words first, then put the proper technical term in brackets right after it, for example:
"run their own code (arbitrary code execution)", "an attacker who is logged in (authenticated attacker)",
"hide system commands in their input (OS command injection)", "get more access rights (privilege escalation)".
Do this for every technical term, once each. Short well-known words need no brackets: CVE, CVSS, patch, VPN, firewall, admin.
Use only facts from the alert. Never invent version numbers, dates or links. If the fixed version is not given,
say "Update to the fixed version listed in the advisory".

Reply with JSON only, with these keys:
  "headline": "<Vendor Product> – <short type of problem>", max 10 words, no CVE number.
              Examples: "Fortinet FortiGate – RCE without login in SSL-VPN",
              "Windows – privilege escalation in the kernel", "Azure Front Door – connectivity issues".
  "vulnerability": 3-4 short sentences.
      For ZERO-DAY / CRITICAL CVE: (1) what the affected part is and what it is used for,
      (2) what the bug is, in simple words, (3) how an attacker uses it and whether a login is needed,
      (4) for a zero-day, that attackers are already using it.
      For OUTAGE: the current status (investigating / identified / fixing) and what users see.
      For PATCH: only the bug that this update fixes: what the bug let an attacker do, in simple words.
      Do not write the CVE number, the severity or the affected versions (they are shown elsewhere).
  "affected": 1 sentence: which products, versions or settings are affected (or who is affected by an outage).
  "impact": 1-2 sentences: what an attacker can do after using the bug.
  "remediation": a list of 2-4 short, practical steps, most important first: update to the fixed version,
      a workaround if one is given, how to check if you were already hacked.
      For OUTAGE: start with "Nothing to patch", then monitor the status page, tell affected users,
      move to a backup if possible. For PATCH: install it, then how to check it is installed."""


def explain(alert, cfg):
    """Ask the AI (Google Gemini by default, any OpenAI-compatible API works) to write the message."""
    ai = cfg.get("ai", {})
    key = env("AI_API_KEY") or env("GEMINI_API_KEY")
    if not ai.get("enabled", True) or not key:
        return None
    facts = (f"Type: {alert.category}\nProduct: {alert.product}\nTitle: {alert.title}\n"
             f"Details: {clean(alert.summary, 1500)}\nFix info: {clean(alert.patch, 500)}\n"
             f"Severity score: {alert.score}\nSource: {alert.source}")
    if alert.related:
        facts += f"\nThis is the fix for an earlier alert: {alert.related}"
    body = {"model": ai.get("model", "gemini-3.8-flash"), "temperature": 0.2,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": STYLE_PROMPT}, {"role": "user", "content": facts}]}
    if ai.get("reasoning_effort"):
        body["reasoning_effort"] = ai["reasoning_effort"]
    url = ai.get("url", "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions")
    try:
        for attempt in range(2):
            r = requests.post(url, json=body, timeout=60,
                              headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
            if r.status_code == 400 and attempt == 0:  # some models reject response_format: retry without
                body.pop("response_format", None)
                continue
            break
        if r.status_code >= 300 or not r.text.strip().startswith("{"):
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:300]!r}")
        text = r.json()["choices"][0]["message"]["content"]
        data = json.loads(re.search(r"\{.*\}", text, re.S).group(0))
        out = {k: short(str(data.get(k, "")), 700) for k in ("headline", "vulnerability", "affected", "impact")}
        steps = data.get("remediation") or []
        if isinstance(steps, str):
            steps = [x for x in re.split(r"\s*(?:\d+[.)])\s+", steps) if x.strip()] or [steps]
        out["remediation"] = [short(str(x), 250) for x in steps][:5]
        if out["headline"] and out["vulnerability"] and out["remediation"]:
            return out
        raise RuntimeError(f"incomplete answer: {text[:200]!r}")
    except Exception as e:
        log(f"AI wording failed, using basic wording: {e}")
    return None


# Common technical phrases -> simple words, with the proper term kept in brackets.
# Longest phrases first. Used when the AI isn't available.
SIMPLE_TERMS = [
    (r"initialization of a resource with an insecure default( vulnerability)?", "unsafe setting that is on by default (insecure default)"),
    (r"(os )?command injection( vulnerability)?", "bug that lets attackers hide system commands in their input (OS command injection)"),
    (r"sql injection( vulnerability)?", "bug that lets attackers hide database commands in their input (SQL injection)"),
    (r"code injection( vulnerability)?", "bug that lets attackers hide code in their input (code injection)"),
    (r"cross[- ]site scripting( \(xss\))?( vulnerability)?", "bug that lets attackers run scripts in other users' browsers (cross-site scripting, XSS)"),
    (r"server[- ]side request forgery( \(ssrf\))?( vulnerability)?", "bug that makes the server send requests for the attacker (server-side request forgery, SSRF)"),
    (r"deserialization of untrusted data( vulnerability)?", "unsafe handling of data sent by users (deserialization of untrusted data)"),
    (r"(path|directory) traversal( vulnerability)?", "bug that lets attackers reach files outside the allowed folder (path traversal)"),
    (r"authentication bypass( vulnerability)?", "way to get in without a valid login (authentication bypass)"),
    (r"(improper|missing|incorrect) authori[sz]ation( vulnerability)?", "missing permission checks (improper authorization)"),
    (r"privilege escalation", "getting more access rights than allowed (privilege escalation)"),
    (r"hard[- ]coded credentials", "built-in password that cannot be changed (hard-coded credentials)"),
    (r"use[- ]after[- ]free( vulnerability)?", "memory bug that can let attackers run code (use-after-free)"),
    (r"type confusion( vulnerability)?", "memory bug that can let attackers run code (type confusion)"),
    (r"((heap|stack)[- ]based )?buffer overflow( vulnerability)?", "memory overflow bug (buffer overflow)"),
    (r"out[- ]of[- ]bounds (write|read)( vulnerability)?", "bug that reads or writes outside the allowed memory (out-of-bounds \\1)"),
    (r"denial[- ]of[- ]service( \(dos\))?( condition| attack)?", "a crash or freeze of the service (denial of service)"),
    (r"information disclosure", "leaking private data (information disclosure)"),
    (r"insufficient (parameter|input) (sanitization|validation)|improper input validation",
     "not checking user input properly (insufficient input sanitization)"),
    (r"remote,? unauthenticated attackers", "attackers on the internet without any login (remote unauthenticated attackers)"),
    (r"unauthenticated (remote )?attackers", "attackers without any login (unauthenticated attackers)"),
    (r"pre-authentication\s+", ""),
    (r"remote,? unauthenticated attacker", "an attacker on the internet without any login (remote unauthenticated attacker)"),
    (r"unauthenticated (remote )?attacker", "an attacker without any login (unauthenticated attacker)"),
    (r"authenticated attacker", "an attacker who is logged in (authenticated attacker)"),
    (r"remote attacker", "an attacker on the internet (remote attacker)"),
    (r"execute arbitrary (os |system )?commands", "run any command they want (arbitrary command execution)"),
    (r"execute arbitrary code", "run their own code (arbitrary code execution)"),
    (r"remote code execution", "running their own code from the internet (remote code execution, RCE)"),
    (r"within the context of the system", "with full system rights"),
    (r"pre-staged malicious content", "harmful files they placed there earlier"),
    (r"insecure web server configuration", "unsafe web server setup"),
    (r"\bcrafted\b", "specially made"),
    (r"\bmalformed\b", "broken"),
    (r"\bleverag(e|es|ed|ing)\b", "us\\1"),
]


def simplify(text):
    """Swap technical phrases for simple words and keep each proper term in brackets (first time only)."""
    out, slots, used = text or "", [], set()
    for i, (pattern, plain) in enumerate(SIMPLE_TERMS):
        def repl(m, plain=plain, i=i):
            new = plain if i not in used else plain.split(" (")[0]
            used.add(i)
            art = re.match(r"(an?|the)\s+", m.group(0), re.I)
            if art and new and not re.match(r"(an?|the|attackers)\b", new, re.I):
                word = "the" if art.group(1).lower() == "the" else ("an" if new[0].lower() in "aeiou" else "a")
                new = f"{word} {new}"
            if new and m.group(0)[:1].isupper():
                new = new[0].upper() + new[1:]
            slots.append(new)
            return f"\x00{len(slots) - 1}\x00"
        out = re.sub(r"\b(?:(?:an?|the)\s+)?(?:" + pattern + r")", repl, out, flags=re.I)
    out = re.sub(r"\x00(\d+)\x00", lambda m: slots[int(m.group(1))], out)
    return re.sub(r"\s{2,}", " ", out).strip()


def short(text, limit=220):
    """Shorten text without cutting a sentence in half: keep whole sentences that fit.
    If even the first sentence is too long, cut at the last comma or 'and' that fits."""
    text = clean(html.unescape(text or ""))
    text = re.sub(r"\((?:see|refer to)[^)]*\)", "", text, flags=re.I)  # "(see URL in Notes)"
    text = re.sub(r"^View CSAF( Summary)?\s*", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= limit:
        return text
    sentences = re.split(r"(?<=[.!?])\s+(?=[A-Z])", text)
    out = ""
    for sent in sentences:
        if len(out) + len(sent) + 1 > limit:
            break
        out = f"{out} {sent}".strip()
    if out:
        return out
    first = sentences[0][:limit]
    cut = max(first.rfind(", "), first.rfind(" and "), first.rfind("; "))
    return (first[:cut] if cut > 40 else first[:first.rfind(" ")]).rstrip(" ,;") + "."


def short_vendor_fix(text):
    """CISA's 'required action' is long legal boilerplate. Reduce it to what to do."""
    t = clean(html.unescape(text or ""))
    if not t or t.startswith("No patch"):
        return ""
    if t.lower().startswith("apply mitigations"):
        return "Apply the vendor's fix or mitigations. If there is no fix, stop using the product."
    return short(simplify(re.sub(r"https?://\S+", "", t)), 220)


def patch_bug_sentence(summary):
    """From an advisory summary, the sentence that says what the bug lets an attacker do."""
    text = short(simplify(summary), 2000)
    for sent in re.split(r"(?<=[.!?])\s+(?=[A-Z])", text):
        if re.search(r"exploit|allow|attacker|could|may", sent, re.I) and len(sent) <= 220:
            return sent if sent.endswith((".", "!", "?")) else sent + "."
    return ""


def patch_affected(summary):
    """'The following versions of X are affected: X >=8.3.0|<=8.3.10, 8.1 (CVE..' -> 'X 8.3.0 to 8.3.10, 8.1.'"""
    t = html.unescape(summary or "")
    m = re.search(r"(?:versions?[^:]{0,80}affected|Affected (?:products|versions))\s*:\s*(.+?)(?=\s*\(?CVE-|\s+CVSS|$)", t, re.I)
    if not m:
        return ""
    v = m.group(1).replace("|", " to ").replace(">=", "").replace("<=", "").replace("<", "before ")
    v = re.sub(r"\s+", " ", v).strip(" ,;.")
    return short(v, 160).rstrip(".") + "." if v else ""


def fallback_explanation(a):
    """Basic wording used when the AI is not available. Kept short: whole sentences only."""
    product = a.product or re.sub(r"\s*\[.*?\]\s*$", "", clean(a.title, 90))
    vendor_fix = short_vendor_fix(a.patch)
    if a.category in ("ZERO-DAY", "CRITICAL CVE"):
        name = re.sub(r"^CVE-\d{4}-\d+\s*[–-]\s*", "", clean(a.title, 160))
        name = re.sub(r"\s*\[.*?\]\s*$", "", name)
        if a.source == "CISA KEV" and ":" in name:  # "Vendor Product: Vendor Product X Vulnerability"
            problem = name.split(":", 1)[1].replace(product, "").strip()
            name = f"{product} – {problem}" if problem else product
        elif a.source == "NVD":
            name = f"{product or 'Watched product'} – critical vulnerability"
        exploited = " Attackers are already using this bug." if a.category == "ZERO-DAY" else ""
        steps = ["Update to the fixed version listed in the advisory."]
        if vendor_fix:
            steps.append(vendor_fix)
        steps.append("Check logs for unknown admin logins or changes.")
        return {"headline": name if len(name) <= 90 else f"{product} – security vulnerability",
                "vulnerability": short(simplify(a.summary), 650) + exploited,
                "affected": f"{product}." if product else "",
                "impact": "",
                "remediation": steps}
    if a.category == "OUTAGE":
        return {"headline": short(a.title, 90),
                "vulnerability": short(simplify(a.summary), 250) or "The service is having problems.",
                "affected": "Apps and users that depend on this service.",
                "remediation": ["Nothing to patch.", "Watch the status page.",
                                "Tell affected users it is a provider problem."]}
    cve = ", ".join(a.cves[:2])
    plain_product = a.product or re.sub(r"\s*\(?CVE-\d{4}-\d+\)?", "", re.sub(r"\s*\[.*?\]\s*$", "", a.title)).strip(" –-:")
    bug = patch_bug_sentence(a.summary)
    fix = bug or a.inherited_bug or "The advisory describes the bug and the fixed versions."
    return {"headline": short(f"{plain_product} – fix for {cve}" if cve else plain_product, 110),
            "vulnerability": fix,
            "affected": patch_affected(a.summary),
            "remediation": ["Install the update.", "Check that the new version is running."]}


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
        vendor, prod = v.get("vendorProject", "").strip(), v.get("product", "").strip()
        product = prod if prod.lower().startswith(vendor.lower()) else f"{vendor} {prod}".strip()
        ransomware = " | Used in ransomware" if v.get("knownRansomwareCampaignUse") == "Known" else ""
        notes_links = [p.strip() for p in (v.get("notes") or "").split(";") if p.strip().startswith("http")]
        patch = v.get("requiredAction", "")
        if notes_links:
            patch += f" {notes_links[0]}"
        out.append(Alert(
            uid=f"kev:{v['cveID']}",
            category="ZERO-DAY",
            title=f"{v['cveID']} – {product}: {v.get('vulnerabilityName', '')}",
            summary=v.get("shortDescription", "")
                    + (" This bug is known to be used in ransomware attacks." if ransomware else ""),
            link=f"https://nvd.nist.gov/vuln/detail/{v['cveID']}",
            patch=patch,
            urgent=True,
            source="CISA KEV",
            product=product,
            advisory=notes_links[0] if notes_links else "",
            deadline=v.get("dueDate", ""),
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
            advisory=patch_refs[0] if patch_refs else "",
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
                # In real use these come from the earlier alert; in a preview, from the patch itself.
                a.related = ""
                a.related_date = f"{dt.date.today():%d %b %Y} (preview)"
                score = cvss_from_nvd(a.cves[0]) if a.cves else ""
                a.inherited_severity = " · ".join(x for x in (severity_word(score), score) if x)
            if a.category in ("ZERO-DAY", "CRITICAL CVE") and not a.score and a.cves:
                a.score = cvss_from_nvd(a.cves[0])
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
        if a.category in ("ZERO-DAY", "CRITICAL CVE") and not a.score and a.cves:
            a.score = cvss_from_nvd(a.cves[0])  # KEV and news items have no score; NVD does
        plain = explain(a, cfg)
        ids = {}
        if deliver(a.full_text(plain), args.dry_run, sent_ids=ids):
            state["seen"][a.uid] = now
            sent += 1
            headline = (plain or fallback_explanation(a))["headline"]
            for c in a.cves:
                alerted[c] = {"ts": now, "title": headline, "tg": ids,
                              "affected": (plain or fallback_explanation(a)).get("affected", ""),
                              "bug": short((plain or fallback_explanation(a)).get("vulnerability", ""), 260), "severity": a.severity_line() or " · ".join(
                    x for x in ("Critical", a.score) if x)}

    if cfg.get("patch_followups", True):
        for p in patches:
            hits = [c for c in p.cves if c in alerted]
            if not hits:
                continue  # not tied to one of our alerts (yet): stay unseen, re-checked next run
            rec = alerted[hits[0]]
            p.related = CVE_RE.sub("", rec["title"]).replace("()", "").strip(" –-")  # CVE is listed below it
            p.inherited_severity = rec.get("severity", "")
            p.inherited_affected = rec.get("affected", "")
            p.inherited_bug = rec.get("bug", "")
            p.related_date = dt.datetime.fromtimestamp(rec["ts"], dt.timezone.utc).strftime("%d %b %Y")
            if deliver(p.full_text(explain(p, cfg)), args.dry_run, reply_to=rec.get("tg")):
                state["seen"][p.uid] = now

    cutoff = now - cfg.get("patch_followup_days", 30) * 86400
    state["alerted"] = {k: v for k, v in alerted.items() if v["ts"] >= cutoff}
    if not args.dry_run:
        save_state(state)


if __name__ == "__main__":
    main()
