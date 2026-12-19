# Cyber Alert Bot → Telegram

Every 5 minutes, GitHub Actions checks these sources and sends new alerts to Telegram (WhatsApp and Microsoft Teams are also supported):

- CISA KEV (zero-days exploited in the wild)
- NVD critical CVEs for our vendors
- Security news (The Hacker News, BleepingComputer, SecurityWeek)
- Vendor advisories (Microsoft, Cisco, Fortinet, Palo Alto, Oracle, CISA)
- Cloud status pages (Azure, AWS, Cloudflare, GitHub, Google Cloud, Palo Alto)

## What you get
One message per alert, in simple English with standard security terms. Each message has a title with the CVE, a severity line (CVSS, CISA KEV), and these sections: Vulnerability, Affected, Impact and Remediation. It ends with the advisory link and the CISA deadline.

- 🚨 **Zero-day:** a vulnerability that attackers are actively exploiting.
- 🔴 **Critical CVE:** a critical vulnerability in a product you watch, with no exploitation seen yet.
- ⚠️ **Outage:** an important cloud service is down.
- 🩹 **Fix available:** only sent when it fixes a zero-day or critical CVE you were already alerted about. In Telegram it arrives as a reply to that alert.

Everything else, including general news, end-of-support notices and the old "Security update" round-up, is no longer sent.

**Wording:** an AI (Google Gemini, free tier) writes each alert from the facts in the source. Add your key as the `GEMINI_API_KEY` secret (get one at aistudio.google.com). Without a key, or if the AI is down, the bot uses the vendor's original wording in the same layout.

**Duplicates:** the bot records what it has already sent in state/seen.json, so you never get the same item twice. When a second site covers a CVE you were already alerted about, that story is skipped.

## Settings (config.json)
- **watch_vendors:** the products and vendors you use.
- **send_categories:** the message types you get (`ZERO-DAY`, `CRITICAL CVE`, `OUTAGE`).
- **patch_followups:** set this to `false` to stop fix messages. **patch_followup_days** sets how long after an alert a fix is still linked to it.
- **ai:** turns the AI wording on or off and sets the model. Any OpenAI-compatible API works: set `url` and `model`, and put the key in `AI_API_KEY` instead.
- **Feeds:** add or remove them under sources.rss. Set `"urgent": true` on a feed to have its items sent.
- **Secrets** (Settings → Secrets and variables → Actions):
  - `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`: chat IDs, comma-separated
  - `GEMINI_API_KEY`: for the simple-English wording
  - `NVD_API_KEY`: optional
  - WhatsApp (optional): `WHATSAPP_TO`, `META_TOKEN`, `META_PHONE_NUMBER_ID`, `META_TEMPLATE_NAME`, `META_TEMPLATE_LANG`
- **See the format:** Actions → cyber-alerts → Run workflow, then tick "Preview".
- **Re-send the "bot is live" message:** delete state/seen.json, then run the workflow again.
