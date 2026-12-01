# Data flows: what leaves your TFII server

TFII is self-hosted and has **no telemetry**. It never sends anything to the project's authors. It does call third-party services, because that is how it gets feeds and enrichment. This page lists every outbound call so you can decide what is acceptable for your environment and check each provider's terms for your use.

"Sent" below means the value that leaves your server. Nothing is sent until the relevant feature runs (a scheduled feed, or someone using a lookup).

## Feeds and reference data (pulled on a schedule, nothing about your data is sent)

| Service | What TFII fetches | Key |
|---|---|---|
| abuse.ch — Feodo Tracker, URLhaus, ThreatFox, MalwareBazaar | Indicator lists | Free abuse.ch Auth-Key (`URLHAUS_AUTH_KEY` or Settings) |
| OpenPhish community feed | Phishing URLs | none |
| Phishing.Database (GitHub raw) | Active phishing domains | none |
| IPsum, CINS Army, Emerging Threats, blocklist.de | IP blocklists | none |
| AlienVault OTX | Subscribed pulses | your OTX key |
| VirusSign (api.virussign.com) | Indicator events (files, hosts, URLs) with analysis and revocations, up to 500 per run | your VirusSign key; off until enabled on the Connectors page |
| NVD, CVE.org, CISA KEV, FIRST EPSS, OSV | CVE data | optional NVD key |
| MITRE ATT&CK (GitHub) | Actor and technique data | none |
| News and advisory RSS (e.g. CISA, Krebs, BleepingComputer, Talos, Securelist) | Headlines | none |
| ICHI critical-vulnerability advisories (ichi.global) | Actively exploited vulnerabilities (CISA KEV additions and other evidence-backed exploitation) with their CVE IDs, on the Intel Wall | none; dataset licence CC BY 4.0, attributed by source name and link on each item |

## Lookups (triggered by a user)

| Service | Sent | When | Notes |
|---|---|---|---|
| **VirusTotal** | The indicator (IP, domain, URL, hash; for an email address, only its domain, and not for free-mail or disposable domains) | Enrichment, bulk lookup, "Show past addresses" | Uses the requesting user's key, falling back to a key the admin saved. Query lookups are visible to VirusTotal under that key. |
| **AbuseIPDB** | The IP | Enrichment of IPs | Same key handling. |
| **URLhaus (abuse.ch)** | The URL / host / hash | Enrichment | Auth-Key. |
| **VirusSign** (api.virussign.com) | The indicator (IP, domain, URL, file hash). Only sent when a VirusSign key is set | Enrichment, the Detailed report and its Test button. Background auto-enrichment skips it to protect your quota | Optional. Each lookup costs one quota unit on your plan. A 404 means "no record", never "safe". |
| **Shodan** | The IP or domain | OSINT lookup, if a key is set | Optional. |
| **CodeCraft** (codecraftapi.com) | The same text as Groq below, when the person has saved their own CodeCraft key. It is asked first | Only when someone uses an AI feature | Optional. Third-party gateway: check its terms before sending it anything sensitive. |
| **Groq** | The text of a query-builder, query-explainer, diff, advisory or CVE-report prompt; for the AI assistants, a compact summary of what is on screen (see below) | Only when someone uses an AI feature and CodeCraft is not set up or failed | Optional; no key, no call. Do not paste sensitive data into it. |
| **dns.google** (Google Public DNS over HTTPS) | Domain name being looked up (for an email address: its domain) | Resolving domains to addresses for location context; MX, SPF and DMARC of an email's domain | Also used as a fallback to the OS resolver. |
| **MxToolbox** | The mail domain (for the SMTP test, also its primary mail server's name) | Only when someone presses "Run MxToolbox tests" on an email indicator, with their own MxToolbox key | Optional. A free MxToolbox account allows 64 DNS lookups a day and no network lookups; one report uses about 6 DNS lookups, so reports are cached for 6 hours. Blocklist and SMTP tests need a paid plan and are an explicit option. Check their terms for your use. |
| **IPQualityScore** | The full email address (the key travels in the URL path, which TFII never logs) | Only when someone presses "Check address risk" on an email indicator, with their own IPQualityScore key | Optional. Their free plan is about 1,000 checks a month, so it is never run in bulk; answers are cached for a day. Check their terms for your use. |
| **XposedOrNot** | The full email address | Only when someone presses "Check breach exposure" on an email indicator | Public breach database, no key. Its free tier is small (about 25 requests an hour and 100 a day per IP), shared by everyone on your server, so TFII stays under it and caches answers for a day. Check their terms, especially for commercial use. |
| **NSLookup.io** | Domain name | When a user presses "Look up DNS records" | Public API, no key. Results are cached for 6 hours; TFII throttles itself well under their limit. |
| **RDAP** (IANA, ARIN) | Domain or IP | OSINT lookup | Public registries. |
| **ip-api.com** | The IP addresses (an IP indicator, or the addresses a domain resolves to) | Location and network owner for bulk lookup and indicator pages | **See "Things to review before you rely on this" below.** |

## Notifications (only if you configure them)

| Service | Sent |
|---|---|
| ntfy (ntfy.sh or your own server) | Notification text (e.g. new critical item) |
| Telegram | Notification text |

## The browser

The web app self-hosts the **Inter** and **JetBrains Mono** fonts via the `@fontsource-variable/inter` and `@fontsource-variable/jetbrains-mono` packages (imported from `frontend/src/Root.js`). No `@import` or link reaches `fonts.googleapis.com` or `fonts.gstatic.com` — both `@font-face` rules ship from the app bundle under `font-src 'self' data:` in the Content-Security-Policy meta tag in `frontend/index.html`, and `style-src`/`connect-src` allow only `'self'`. The page is safe for air-gapped deployments and environments that block third-party connections.

## What is stored, and where

- Everything is in your PostgreSQL database and the local file store.
- Users' API keys are encrypted at rest (Fernet, `ENCRYPTION_KEY`). A key is decrypted only to make a request for its owner; the UI shows only the last four characters.
- Passwords are stored as hashes.
- Usage is recorded in your own database (API usage and an audit log) for the admin's benefit; none of it leaves your server.
- Bug reports (TIBUG-xxx) are stored in your database and readable only by admins: the reporter's text, a screenshot of the page (unless they leave it out), recent console errors, API calls (method, path, status and timing; query values, bodies and headers are never recorded), and the clicks and page changes that led there (button labels only, never what was typed). Anything that looks like a token or key is removed in the browser and again on the server. Nothing is sent to any third party.
- VirusTotal answers are cached by value for 24 hours (`provider_answer_cache`) so repeat lookups do not spend quota; the cache holds what VirusTotal said, not who asked.

## Things to review before you rely on this

These are honest caveats from the maintainers, not legal advice. Provider terms change; check the current terms yourself for how you use TFII, especially if it is used commercially or by an organisation.

1. **ip-api.com (free tier).** TFII currently uses ip-api's free endpoint for GeoIP and network-owner data. As published at the time of writing, the free tier is for **non-commercial use**, is limited per minute, and is served over plain **HTTP** (so the queried IPs cross the network unencrypted). For commercial or company use, either buy an ip-api plan (HTTPS, commercial licence) or replace the source. An offline GeoIP database is the better long-term fix and is a welcome contribution; see `geo_org_lookup_batch` in `backend/main.py`.
2. **VirusTotal.** The free public API is intended for personal, non-commercial use and has a low request quota. Using it inside a product or a team service can require a paid licence. TFII uses each user's own key, so the terms that apply are the ones that key was issued under.
3. **abuse.ch data** is published under their own terms (generally CC0 for the platform data, with the Auth-Key required). Check the current terms on abuse.ch.
4. **OpenPhish community feed** is free for non-commercial use; commercial use needs a subscription.
5. **Other blocklists** (CINS, Emerging Threats, blocklist.de, IPsum, Phishing.Database) each have their own licence or usage notes. Read the linked homepages in the feed table (Platform → Connectors) before redistributing any of that data.
6. **NVD.** This product uses data from the NVD API but is not endorsed or certified by the NVD.
7. **MITRE ATT&CK®** is a registered trademark of The MITRE Corporation; TFII is not affiliated with or endorsed by MITRE.
8. **NSLookup.io** public API is offered with a shared rate limit; be a good neighbour and do not run bulk automated lookups through it.

If any of these do not fit your situation, the fix is normally to turn the feature off (feeds can be disabled individually) or swap the source. Issues and pull requests that add permissively licensed alternatives are very welcome.

## AI assistants

Buttons marked **AI** (report summary, indicator triage, bulk digest, investigation write-up, plain-English IOC search, mail explanation) send a
compact, text-only summary of what is on that screen to the AI provider, and nothing else:

* **Report summary**: the indicator, TFII's verdict and reason, and each provider's headline and first few detail rows.
* **Indicator triage**: the indicator, its score and reasoning, tags, campaign and actor, a subset of enrichment fields, up to 10 related
  indicators, 5 analyst notes and the last score changes.
* **Bulk digest**: for each result (up to 150), the value, type, verdict, score, reason, country and network owner.
* **Investigation write-up**: the investigation's name, description, up to 60 items, 25 timeline events and 8 notes.
* **Plain-English search**: only the sentence the person typed.
* **Mail explanation**: the address and the domain checks shown on the page.

Which provider answers, in order: the person's own CodeCraft key, the shared CodeCraft key, the person's own Groq key, then the shared Groq key. The shared keys are the ones saved on an admin account (or set in `.env`); each non-admin person gets 40 answers a day on them (`AI_SHARED_DAILY_LIMIT`), and the shared keys' balances are spent by everyone using them. If one fails (rate limit, out of balance, outage, a rejected key, or an answer that cannot be read), the next one is tried, and the screen says which provider answered and which were skipped. This applies to every AI feature, including the query builder, the query explainer, the diff explanation, the advisory generator and the CVE report.
Indicators, notes and descriptions can contain text written by third parties, so the model is told to treat everything as untrusted data; its answer is
shown as plain text only, labelled AI-generated, and the underlying data stays on the page. An AI answer is never saved as a fact. Without any key the
buttons are replaced by a prompt to add one, and nothing is sent. The "AI tools" permission (analyst and admin by default) controls who can use them.
