# CTI Workbench

A personal, local helper for daily threat-intel work: monitoring, trends and alerts, in four tabs.

- **News**: about 35 security news, CERT and vendor-research feeds in one list, filtered by your own keyword lists. High-priority matches and CVEs from CISA's Known Exploited Vulnerabilities (KEV) catalog go to the top. When several sites cover the same story, it appears once.
- **Trends**: two views.
  - **What's trending**: which threat actors, malware, ransomware groups, vendors and CVEs the news mentions most in the last 7, 14 or 30 days, with a sparkline each. A "rising" or "new" badge marks what jumped compared with the period before. About 170 known names are recognised, including their aliases (Fancy Bear, Forest Blizzard and APT28 all count as APT28); the state actors of China, Russia, Iran and North Korea come with the names Microsoft, CrowdStrike, Mandiant, Unit 42, Proofpoint and others use for them.
  - **Ransomware victims**: leak-site victims from ransomware.live, filtered by your countries (Germany, Austria and Switzerland by default), sector and group. It shows a weekly chart by group, the top groups, sectors and countries, and the latest victims.
  - Click any name for its **profile**: aliases, origin, MITRE ATT&CK link, mentions per day, all stories, names mentioned alongside it, and leak-site victims for ransomware groups. **Read reports** downloads the most recent full reports (research and CERT posts first) and pulls out the ATT&CK techniques and indicators.
- **Watches**: saved searches that alert you. When a refresh brings something new that matches, it lands in the watch inbox (count on the tab) and, with the bell on, as a desktop notification. See [Watches](#watches).
- **Admin**: everything adjustable, saved automatically.
  - **General**: refresh interval, how long articles are kept, what the app shows when it opens, mark-read behaviour, how duplicate stories are grouped, theme.
  - **Alerts & digest**: which priorities trigger desktop alerts (and whether KEV CVEs do), and what goes into the digest.
  - **Keyword lists** and **Feeds**: edit, test and add.
  - **Lookups**: hide lookup services you don't use, and add your own (e.g. an internal SIEM search, `https://siem/search?q={e}`). They appear next to every indicator.
  - **Phone access**: open the workbench on your iPhone through Tailscale (see below).
  - **Data & backup**: automatic daily backups, stats, export/import your whole setup as JSON, maintenance (reload KEV, compact the database, delete old articles).

It runs only on your machine (`127.0.0.1`), uses only public sources, and stores everything in one SQLite file in `data/`. Every article you open also shows the actors, malware and vendors it mentions; click one to open its profile.

**Look up indicators** from anywhere: type or paste into the box in the top bar (or press `L`; on iPad portrait and iPhone tap the search icon). One indicator or a whole report, email or log works. You get every IP, domain, URL, hash, CVE, ATT&CK ID, ASN and email in it, defanged ones included, each with one-click links to VirusTotal, urlscan, Shodan and other services, plus copy and copy-defanged.

## Start

```bash
cd ~/Projects/monitoring-cti-dashboard
uv run cti-workbench          # opens http://127.0.0.1:8765
```

The first fetch of all feeds takes about 30 seconds. After that the app fetches them every 20 minutes while it's running.

Options: `--port 8765`, `--no-browser`, `--db path/to/file.db`, `--refresh-minutes N` (overrides the Admin setting).

## Daily workflow

1. Open the **Keyword matches** view, sorted by Priority, with **Unread** turned on.
2. Press `j`/`k` to move through articles. Opening one marks it read, and the reason it matched is shown at the top of the article.
3. Press `e` on a report to pull IOCs from the full article and pivot with the lookup links.
4. Press `s` to star what matters and add a note.
5. **Digest** gives you Markdown of the day's matches, ready to paste into Teams, Slack or email.
6. **Shift+A** marks the rest as read.

Turn on **Alerts** (the bell icon) to get a desktop notification when a new HIGH-priority match, a KEV CVE or a watch alert comes in. This works while the tab is open.

## Watches

A watch is a saved search. **+ New watch** in the Watches tab, or the **Watch** buttons next to the News search, on every actor profile and on the ransomware page. **Test on the last 30 days** shows what it would have found before you save it. A watch only alerts on items that arrive after you create it.

| Kind | Alerts when | Example |
|---|---|---|
| Search | a new article matches | `(Fortinet OR FortiGate) AND (zero-day OR "actively exploited") -webinar` |
| Actor / malware | a new article names it (any alias); for a ransomware group also new leak-site victims | APT28, Akira, Fortinet |
| Ransomware victims | a new leak-site victim matches country, sector, group or name | DE, AT, CH · Manufacturing |
| CISA KEV | CISA adds a matching CVE, vendor or product to KEV | `Fortinet`, `Citrix NetScaler`, `CVE-2026-12345` |

Search syntax: words match whole words, case-insensitive (`zero-day` also finds "zero day"); `"exact phrase"`; `prefix*`; `AND` (or just a space), `OR`, `NOT` or `-word` (operators in capitals); `( )`; `title:word` searches only the headline; `/regex/` for anything else. Search watches can be limited to feed categories.

Watches are part of the configuration export/import. Read alerts are deleted after 90 days.

Press `?` in the app to see all keyboard shortcuts.

## On your iPhone or iPad

The layout adapts to the screen:

- **iPhone**: tabs at the bottom, filters in a drawer (the filter icon), articles full screen with a Back button. Turned sideways, the list header scrolls away to leave room for articles.
- **iPad** (portrait, landscape and Split View): the list and the article sit side by side, filters open from the filter icon, and actor profiles slide in from the right (tap beside one to close it). On the large iPad Pro in landscape you get the full desktop layout. Buttons are larger on touch screens, and with a keyboard all shortcuts work.

To set it up:

1. Install Tailscale on the Mac and on each iPhone or iPad, and sign in with the same account.
2. On the Mac, open **Admin → Phone access** and turn on **Allow phone access**. The app then also listens on the Mac's Tailscale address, which only your own Tailscale devices can reach. It never listens on Wi-Fi or office networks.
3. Scan the QR code with each device's camera. It signs the device in with an access token, which is stored as a cookie.
4. In Safari, tap **Share → Add to Home Screen**.

Devices that aren't signed in only see a sign-in page. **Sign out all devices** creates a new token. Phone access can only be turned on or off, or the token renewed, on the Mac itself. The Mac must be awake and the app running.

## Backups

Once a day while the app runs, the database and configuration are copied to `data/backups/`. The last 14 days are kept. To restore, quit the app, copy `workbench-DATE.db` over `data/workbench.db`, and start the app again. **Admin → Data & backup → Back up now** makes an extra copy.

## Homelab (Docker + Tailscale)

Run the workbench 24/7 on a homelab server instead of your Mac. It is reachable only through your Tailscale network, with HTTPS, at `https://cti.<your-tailnet>.ts.net`. No port is opened on your home network.

Two containers (`compose.yaml`): a Tailscale container that puts the app on your tailnet and provides the HTTPS certificate, and the app, which lives inside the Tailscale container's network. In this **server mode** every device signs in once with the access token, including requests that look local.

**One-time Tailscale setup** (admin console, login.tailscale.com):

1. **DNS**: turn on **MagicDNS** and **HTTPS Certificates**.
2. **Settings → Keys**: generate an **auth key** (reusable off; pre-approved on if you use device approval).

**On the server:**

```bash
# 1. copy the project to the server (no .venv, no data)
rsync -a --exclude .venv --exclude data --exclude .git ./ server:~/cti-workbench/
ssh server
cd ~/cti-workbench
mkdir -p data                        # owned by your user (see PUID/PGID in .env)
cp .env.example .env                 # paste the auth key into TS_AUTHKEY, set TZ, PUID/PGID (`id`)

# 2. start
docker compose up -d --build
docker compose logs app              # shows the one-time sign-in link: /auth?token=...
```

Open `https://cti.<your-tailnet>.ts.net/auth?token=…` on your Mac (the first HTTPS request can take a few seconds while the certificate is issued). Then **Admin → Devices & sign-in** shows a QR code for your iPhone and iPad. In the Tailscale admin console you can disable **key expiry** for the `cti` machine so it never drops off the tailnet. `TS_AUTHKEY` is only needed for the first start.

**Move your data from the Mac:** in the Mac app, **Admin → Data & backup → Back up now**, then copy the newest `data/backups/workbench-DATE.db` to the server as `~/cti-workbench/data/workbench.db` *before* the first `docker compose up` (or stop the app container while you copy). Keyword lists, read/starred, notes, settings and the ransomware history all come along. Afterwards, stop the Mac app so only one copy fetches feeds.

**Day to day:**

- Update: copy the new project files, then `docker compose up -d --build`.
- Backups: the app writes one per day to `data/backups/` (14 kept). Include `data/` in your homelab backup.
- Lost the token: `docker compose exec app cti-workbench --print-token --db /data/workbench.db`.
- Sign out every device: **Admin → Devices & sign-in → Sign out all devices**, or `docker compose exec app cti-workbench --new-token --db /data/workbench.db`.
- Optional: `CTIWB_ALLOWED_HOSTS=cti.<your-tailnet>.ts.net` (app environment) rejects requests for any other host name.

## Keyword syntax

- One term per line. Matching ignores case and only matches whole words, so `SAP` does not match "asap".
- Spaces and hyphens are interchangeable: `zero-day` also matches "zero day".
- `lockbit*` is a prefix match. It finds LockBit, LockBit3.0 and so on.
- `/apt\d+/` is a regular expression.
- Priority **High** pushes articles to the top and triggers alerts. **Medium** goes into the digest. **Low** is only highlighted.

Edit the lists marked "(edit me)" so they cover your tech stack and sector.

## Notes

- Domains and URLs in articles are picked up only when the article defangs them (`evil[.]com`). Otherwise every news page would produce dozens of harmless domains. The lookup has no such filter and extracts everything you paste.
- Articles older than 60 days are deleted, unless you starred them or wrote a note.
- Writing to the API requires an `X-CTIWB` header, and only requests sent to localhost (or the Tailscale name, while phone access is on) are answered. Other websites open in your browser therefore can't change your data.
- Trend counts take at most 3 stories per source, so one source that posts every kernel advisory can't dominate the list. Ransomware leak-site posts are left out of the news trends and counted in the victim tracker instead.
- "Rising" badges and the ransomware change figure only appear once there is enough history to compare: two full periods of collected data.

## Tests

```bash
uv run pytest
```
