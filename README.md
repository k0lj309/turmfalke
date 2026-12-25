<p align="center">
  <img src="src/cti_workbench/static/logo.svg" width="112" height="112" alt="Turmfalke logo: a T whose crossbar ends in a falcon wing">
</p>

<h1 align="center">Turmfalke</h1>

<p align="center"><b>Personal threat-intel monitoring from public sources</b><br>
News · Trends · Ransomware victims · Watches</p>

Which vulnerabilities affect the products you use? Which groups are targeting your sector? Turmfalke (German for kestrel, the small falcon that hovers in place while it watches the ground) brings security news, CERT advisories, research and ransomware claims into one local dashboard. Set up watches for your products, region and threat actors, then review the last 24 hours in one inbox.

- Uses **public sources only**. No account, no API key, no connection to commercial TI platforms.
- Runs **locally on your computer** (`127.0.0.1`) or **in your own homelab**, reachable only through your private Tailscale network.
- **All data lives in one SQLite file** (`data/workbench.db`). No telemetry, no cloud.
- Works on **macOS and Linux** (Docker for the homelab); Windows should work but isn't tested.

> **Status**: a personal project, built and used by one analyst and maintained in spare time. It is not affiliated with, endorsed by or connected to any security vendor; feed and product names belong to their owners. Issues and suggestions are welcome, see [Contributing](#contributing).

![A 40-second tour: prioritised News, the KEV view, indicator lookup, an actor profile, ransomware victims, testing a watch, the Catalog, keyword lists and feed health](docs/screenshots/demo.gif)

## Contents

- [What it does](#what-it-does)
- [Quick start](#quick-start)
- [What an alert looks like](#what-an-alert-looks-like)
- [How it works](#how-it-works)
- [Transparency: what data goes where](#transparency-what-data-goes-where)
- [Security](#security)
- [Limits](#limits)
- [Sharing with MISP or as STIX](#sharing-with-misp-or-as-stix)
- [Using it](#using-it)
- [iPhone and iPad](#iphone-and-ipad)
- [Homelab (Docker + Tailscale)](#homelab-docker--tailscale)
- [Backups](#backups)
- [Project layout and development](#project-layout-and-development)
- [Updates and releases](#updates-and-releases)
- [Contributing](#contributing)
- [License](#license)

## What it does

Turmfalke has three tabs: **News**, **Trends** and **Watches**. **Settings**, including the **Catalog**, open from the gear icon at the top right.

**News**: about 35 feeds in one list, sorted by priority.
- Sources: news sites (BleepingComputer, The Record, heise Security …), CERTs (CISA, CERT-Bund, CERT.at, NCSC UK, SANS ISC) and research blogs (Unit 42, Talos, Google Threat Intelligence, Microsoft, CrowdStrike, Sekoia …).
- Your **keyword lists** decide what goes to the top. Articles that name a CVE from the **CISA KEV catalog** (vulnerabilities known to be exploited) always go to the top.
- The same story from several sites appears once.
- Every article shows **why** it was flagged, which actors and products it names, and its indicators (IPs, domains, hashes, CVEs) with links to about 35 lookup services.

![News view with an open article](docs/screenshots/news.png)

**Trends** has two views:
- **What's trending**: which actors, malware, ransomware groups, vendors and CVEs come up most in the last 7, 14, 30 or 90 days, with a bar per day and, once there is enough history, "rising"/"new" badges. CVEs carry the product they affect (from the KEV catalog, otherwise the product the stories name most) and their EPSS score. Switch to **Heatmap** for one grid of the most-named names × days: darker means more stories that day, so waves and one-day spikes stand out. Click a name for its **profile**: aliases, origin, MITRE link, every story, names often mentioned alongside it and, on request, ATT&CK techniques and indicators from the full reports. Click a CVE to see all its stories in News, including the ones you've already read (this turns **Unread only** off).
- **Ransomware victims**: victims from leak sites (data from ransomware.live), filtered by your countries (default: DE, AT, CH) and group.

![What's trending](docs/screenshots/trends.png)

**Watches**: saved searches that alert you, with one inbox for all matches. See [What an alert looks like](#what-an-alert-looks-like).

![Alert inbox with matches from several watches](docs/screenshots/watches-inbox.png)

**Catalog** (Settings → Catalog, key `4`): every threat actor, malware family, ransomware group and vendor or product Turmfalke recognises, with its aliases, how often it was mentioned in the last 30 days and which watches use it.
- **Edit** a name to add aliases (one per line, a trailing `*` matches prefixes), turn off matching for an ambiguous name, add case-sensitive spellings or sources to ignore. **Preview matches** tests the change against the last 30 days before you save. **Restore defaults** undoes your edits to a built-in entry.
- **Add entity** for a group or product Turmfalke doesn't know yet.
- **Collections** group names (e.g. "Our vendors") so one watch can follow all of them; **tags** help you sort the list. **Filters** narrows the list by type, activity or your changes.
- Your changes are stored locally and travel with configuration exports.

**Settings** (gear icon at the top right, key `,`): fetching and retention, alerts and digest, keyword lists, feeds with a health check per feed, lookup services, phone access, backups and export/import. A number on the gear means some feeds need attention.

| Catalog | Settings |
|---|---|
| ![Catalog](docs/screenshots/catalog.png) | ![Settings with the feed health check](docs/screenshots/settings.png) |

**Everywhere** there is the **indicator lookup** (key `L`). Paste one indicator, a whole report or a log, defanged values like `evil[.]com` included. You get every IP, domain, URL, hash, CVE, ATT&CK ID, ASN and email address in it, with lookup links and "Copy" / "Copy defanged".

## Quick start

You need [uv](https://docs.astral.sh/uv/). uv installs Python 3.11 or newer by itself.

```bash
git clone https://github.com/k0lj309/turmfalke.git
cd turmfalke
uv run turmfalke          # opens http://127.0.0.1:8765
```

The first fetch of all feeds takes about 30 seconds. After that Turmfalke fetches every 20 minutes while it runs (Settings → General).

Options: `--port 8765`, `--no-browser`, `--db path/to/file.db`, `--refresh-minutes N`.

### Your first watch

1. Open **Watches → Watch templates** and choose **Exploited vulnerabilities**. Replace the sample vendors with your own, one per line.
2. Select **Test on the last 30 days** after the first refresh. Adjust your terms, then choose **Create watch**. Leave the seven-day option checked to populate the inbox immediately.
3. Select **All alerts → Last 24 hours** to review news, CISA KEV additions and ransomware claims. The counts use inbox arrival time, so older items added by backfill count too. Each item counts once across matching watches. The list shows each watch match separately.

For regional monitoring, try **Regional ransomware** and check the country codes before saving. For the News ranking, replace the sample tech stack and sector under **Settings → Keyword lists**.

## What an alert looks like

A **watch** is a saved search. When a fetch brings something new that matches, it lands in the **inbox** of the Watches tab. The number on the tab is the count of unread alerts.

Each alert shows:
- the **title**: the headline; for ransomware "victim – group", for KEV the CVE and its name
- **which watch** matched, with its icon
- **the source** (feed, leak site or CISA KEV) and details such as category or country
- **when** it happened

A yellow dot means unread. Clicking an alert opens the article in the News tab, the leak post or the CVE lookup, and marks it read. The check mark marks it read without opening it.

With the **bell** in the top right turned on, you also get a **desktop notification** from the browser. Its title is the alert's title, followed by "Watch: ‹name› · ‹source›". Clicking it opens the Watches tab. This works while Turmfalke is open in a browser tab. There are deliberately no push notifications to the phone; there you see the count on the tab when you open the app.

| On the iPhone | Creating and testing a watch |
|---|---|
| ![Alerts on the iPhone](docs/screenshots/phone-alerts.png) | ![Watch editor with test results](docs/screenshots/watch-editor.png) |

### Kinds of watches

| Kind | Alerts when … | Example |
|---|---|---|
| **Query builder** | a story meets every required row and matches no exclusion | (Akira OR Qilin) AND a KEV CVE, excluding webinars |
| **Text search** | a new article matches the search | `(Fortinet OR FortiGate) AND (zero-day OR "actively exploited") -webinar` |
| **Actor / malware** | a new article names it or one of its aliases; for ransomware groups also new victims on their leak site | APT28, Akira, ClickFix, Fortinet |
| **Ransomware victims** | a new victim matches country, group or one of your names or domains | DE, AT, CH · Akira · `Acme, example.de` |
| **CISA KEV** | CISA adds a matching CVE, vendor or product to the KEV catalog | `Fortinet`, `Citrix NetScaler`, `CVE-2026-12345` |

### Building a watch

Choose **Query builder** in **+ New watch**. Type a word or phrase, pick a catalog name or type, choose a keyword list, or look for any CVE or only CVEs in CISA KEV.

1. Pick Akira, then choose **OR condition** in the same row and pick Qilin. Either group qualifies.
2. Choose **AND condition** and select a CISA KEV CVE. The story must also mention a CVE in the catalog.
3. Choose **Exclude** and enter webinar. Any match in an exclusion row rules out the story.

Choose **OR group** when each alternative needs its own conditions. For example, put Akira and Cisco on separate rows in the first group, then Qilin and Fortinet on separate rows in the second. Excluding webinar gives `((Akira AND Cisco) OR (Qilin AND Fortinet)) AND NOT webinar`. Each group needs a positive condition. Exclusions, categories and search scope apply to every group.

Use up to eight rows total across groups and exclusions, with 40 alternatives each and 120 characters per word or phrase. At least one positive row is required. Select up to 50 feed categories or leave them empty for all feeds. The live preview shows 30 days of matches, daily counts and sample stories. For deeper nesting, use **Text search**.

**Search scope** defaults to headline and summary. The builder also offers **Headline** and **Full story**. Text and actor watches offer **Also search the full story**. Full story checks up to 120,000 characters of available body text alongside the headline and summary. Exclusions apply across that scope. Previews and backfills use cached bodies and fall back to feed text when unavailable.

**Each alert explains itself**: the matching words are marked in a short excerpt (from the story if it was found in the full text), followed by the facts that matter: other actors, malware and vendors named in the story and its CVEs (with KEV); for a ransomware victim its country and what the group writes; for a KEV entry the product, whether it is used by ransomware, EPSS and the patch deadline. Names and CVEs are clickable.

**A new watch starts quiet**: it alerts on what arrives after you create it, so it doesn't flood you with old news. To see right away what it catches, leave **Start with matches from the last 7 days** on when you create it, or use **Show matches from the last 7 days** in an empty inbox. Both add real matches only.

Create watches with **+ New watch** in the Watches tab, or with the **Watch** buttons: next to the News search (takes the search text), on every actor profile, and on the ransomware page (takes the filters). For other watch types, **Test on the last 30 days** shows what the watch would have found before you save it.

**Search syntax**:
- Words match whole words, case doesn't matter. `zero-day` also finds "zero day".
- `"exact phrase"`, `prefix*`
- `AND` (or just a space), `OR`, `NOT` or `-word`. Operators in capitals.
- `( )` to group, `title:word` searches the headline only, `/regex/` for anything else.
- An invalid search gets a clear error message instead of silently finding nothing.

## How it works

### One fetch, step by step

```mermaid
flowchart LR
    A[Timer: every 20 min<br/>or the refresh button] --> B[Fetch feeds<br/>in parallel]
    B --> C[Store new articles]
    C --> D[CISA KEV<br/>at most every 12 h]
    D --> E[ransomware.live<br/>new leak posts]
    E --> F[Check watches<br/>new alerts to the inbox]
    F --> G[Backup<br/>once a day]
```

1. **Feeds**: up to 8 at a time. Turmfalke sends `If-None-Match` / `If-Modified-Since`, so unchanged feeds transfer nothing. Each article is stored once, unique per feed and link. An entry without a date gets the time it was first fetched.
2. **KEV**: the full KEV catalog from CISA (JSON) is loaded at most every 12 hours. Turmfalke records when each CVE first appeared.
3. **Ransomware**: the newest victims from the ransomware.live RSS feed on every fetch. The feed lists about the last 200 claims, a few days' worth, so victims are only missed if Turmfalke was off for several days. It names victim, group and country, but no sector. Here too Turmfalke records when each victim first appeared.
4. **Full text**: when an active watch requests full text: the pages of the new articles are read, at most 60 per fetch, 4 at a time, each page once (a page that can't be read isn't tried again). Unrestricted full-text searches skip the ransomware feed by default.
5. **Watches**: each active watch looks only at what arrived since its last run, and every match enters the inbox once. The very first KEV download and articles older than a week never alert. A new watch won't flood you with old items.
6. **Backup**: once a day, unless turned off (see [Backups](#backups)).

### Why an article is at the top

Every article gets points:

| Reason | Points |
|---|---|
| Match in a keyword list with priority **High** | 100 |
| … **Medium** | 10 |
| … **Low** | 1 |
| The match is in the headline | that list's points × 2 |
| The article names a CVE from the KEV catalog | +50 |

"Priority" sorting orders by points, then by date. The tier (High / Medium / Low) is the highest priority among the matched lists. A KEV CVE always makes an article **High**. At the top of each article, "Why you're seeing this" lists which list matched with which words.

**Duplicates**: two articles from *different* sources count as the same story when they were published within 72 hours of each other and
share enough headline words: at least 3 words in common and at least 50 % overlap, ignoring filler words like "new", "attack" or "security".

Window and threshold are adjustable under Settings → General.

### How actors, malware and products are recognised

A built-in, curated catalog knows **174 names with about 400 aliases**: 68 actors, 42 malware families, 30 ransomware groups and 34 vendors/products. For the state actors of China, Russia, Iran and North Korea it includes the names Microsoft, CrowdStrike, Mandiant, Unit 42, Proofpoint and other vendors use. "Forest Blizzard", "Fancy Bear" and "UAC-0001" all count for APT28.

To avoid false matches:
- Only whole words count.
- Names that are also ordinary words only count with context: "Play ransomware", not "Play".
- Microsoft's old names are chemical elements (ZINC, MERCURY, IRIDIUM). They only count in exactly that spelling, and not as part of an all-caps company name like "MERCURY DRUG CORPORATION".
- The built-in catalog lives in [`entities.py`](src/cti_workbench/entities.py) and can be extended there. A test makes sure every alias belongs to exactly one name. Local changes are stored in SQLite.

### How trends are counted

- Turmfalke counts stories that name something in the headline or summary.
- **At most 3 stories per source** count for each name, so one source that posts every kernel advisory separately can't decide the trend.
- The small bars show how many sources mentioned the name on each day of the period.
- Ransomware leak posts don't count toward news trends; they're counted in the victim tracker.
- **"Rising"/"new" badges** appear only once there is enough history to compare: two full periods of collected data. Until then Turmfalke says when they start. Articles must also be kept for two periods: the 90-day view needs "Keep articles for" (Settings → General) set to 180 days. Raising it does not bring back deleted articles, so the badges start two periods later.

### Feed health

Feeds break quietly: a site moves its feed, blocks automated requests or stops updating. Settings → **Feeds** checks every feed after each fetch:

| Status | Meaning |
|---|---|
| **OK** | fetching works; shows how often the feed usually posts and when the newest story arrived |
| **Last fetch failed** | one or a few failures, often a short outage; nothing to do yet |
| **Failing for …** | fetching has failed for at least 6 hours and 3 tries in a row (the error is shown) |
| **Lists no stories** | the address answers but contains no stories: the feed has probably moved |
| **No new story for …** | fetching works, but nothing new for much longer than usual: at least a week, and at least 4 times the feed's usual gap between stories |

How often a feed "usually" posts comes from the dates of its own stories over the last 30 days, so it works from the first day. The last three need attention: they go to the top of the list, and a count appears on the gear icon. The refresh button on a row fetches that feed right away.

The CISA KEV catalog and the ransomware.live victims are checked the same way under **Other sources** on the same page: when one has failed for 6 hours and 3 tries, it counts on the gear icon too, and the ransomware view says so next to its last update.

### Indicators

- **In articles**, domains and URLs count only when they are defanged (`evil[.]com`, `hxxp://`). Otherwise every news page would produce dozens of harmless domains. IPs, hashes, CVEs and so on are always recognised.
- **The indicator lookup (`L`)** has no such filter and extracts everything you paste.
- **An article's full text** can be fetched automatically for full-story watches or manually with `E` / "Extract from full article", or "Read reports" on a profile.

## Transparency: what data goes where

Turmfalke sends **nothing** to vendors, analytics services or its developer. There are no accounts and no telemetry. It makes outbound connections only in these cases:

| Destination | When | What is sent |
|---|---|---|
| The feeds (list under Settings → Feeds) | on every fetch | a plain request for the feed address. User-Agent: `turmfalke/<version> (personal RSS reader)`. No cookies. If a site refuses with HTTP 403, Turmfalke retries once with `curl`; some sites (e.g. cisa.gov) block Python's network library but not curl. That sidesteps the site's filter, so it can be turned off under Settings → General ("Retry blocked feeds with curl"), and it is never used for article pages. |
| CISA (`cisa.gov`) | at most every 12 hours | a request for the public KEV catalog |
| ransomware.live (`www.ransomware.live`) | on every fetch | a plain request for its public RSS feed of new victims |
| FIRST EPSS (`api.first.org`) | when you open an article that names CVEs, or the Trends tab lists CVEs; cached for 24 hours | **only the CVE IDs**, e.g. `CVE-2026-1234` |
| An article's web page | when you ask for the full text (`E`, "Read reports"), or for new articles while a watch requests full text (at most 60 per fetch, each page once) | a request for the article URL, like a normal page visit. Public internet addresses only, never your home network. |
| Lookup services (VirusTotal, Shodan, urlscan …) | **only when you click a link** | the indicator is part of the link your browser opens |
| Your MISP server (if set up) | **only when you press Send to MISP**, and for the connection test | title, link, source, TLP, tags and the entries you ticked |
| Your MISP server (if set up) | when you open **Review & share** | the recognised indicators, to check them against its warning lists; names are compared inside Turmfalke |
| Tailscale | only with phone access or the homelab | connects your devices to each other. Content is end-to-end encrypted (WireGuard); Tailscale can't see it. |

What you paste into the indicator lookup **stays with Turmfalke** (your computer, or your own server in the homelab). It goes to an outside service only when you click a lookup link. When you open a link from Turmfalke, the target site doesn't learn where you came from: Turmfalke sends `Referrer-Policy: no-referrer`.

### What is stored

Everything is in `data/workbench.db`, in the project folder or the Docker volume:

| Data | Kept for |
|---|---|
| Articles (title, link, summary, read/starred, your notes, story text if read) | 60 days (adjustable, 7–730). Starred articles and articles with a note are kept. |
| Feeds, keyword lists, watches, settings, device sign-in token, MISP address and API key, ignored indicators | until you change or delete them |
| Watch alerts | read ones 90 days, unread ones until you read them |
| KEV catalog / EPSS scores | KEV always complete and current / EPSS as a 24-hour cache |
| Ransomware victims | 400 days |
| Backups (`data/backups/`) | the last 14 days |

The browser stores view settings (filters, sorting, theme, trends mode, hidden sources), unsaved note drafts until you save them, and the sign-in cookie.

The `data/` folder is excluded from git (`.gitignore`), so your data never ends up in the repository.

## Security

- **Listens locally only**: on your computer only on `127.0.0.1`. Phone access is only through the Tailscale address, never on Wi-Fi or an office network.
- **Sign-in with a token**: every device except the computer running Turmfalke signs in once with a token (192 random bits) and gets an `HttpOnly` / `SameSite=Strict` cookie. Wrong attempts are delayed by one second. In the homelab every device has to sign in. "Sign out all devices" creates a new token.
- **Protection from other websites**: other sites open in your browser can't change anything, because writes need a custom header (`X-CTIWB`), and unknown host names are rejected (protection against DNS rebinding).
- **Feed content is never inserted as HTML**, only shown as text. On top of that: a strict Content Security Policy, `X-Frame-Options: DENY` and `nosniff`.
- **Blocked stays blocked for articles**: when a site refuses automated visits to its article pages, Turmfalke accepts that and doesn't try another way.
- **No access to your own network**: full-text fetches only go to public addresses. A link in a feed can't reach your router, your NAS or Turmfalke itself, not even through redirects.

## Limits

So you know what you can rely on and what you can't:

- **Headline and summary only**: recognition, trends and keyword lists see what the feed delivers, usually a short teaser. Anything that appears only deep in the article is missed, unless a watch reads the full story or you fetch it with `E`.
- **Full text is a best effort**: some sites block automated visits or load the story with JavaScript; then the watch only sees the teaser. Pages that name many actors in passing (overviews, "how to" guides) can match too.
- **The name catalog is curated**: Turmfalke recognises groups listed in the built-in catalog or added locally under Settings → Catalog. Generic words like "Russian" or "China-nexus" are deliberately not mapped to an actor.
- **Ransomware data is criminals' claims**: it comes from leak sites (via ransomware.live). It isn't verified and can be duplicated, wrong or late.
- **Trends need history**: there are no comparison figures in the first weeks.
- **Alerts only while Turmfalke runs**: watches are checked on every fetch, so only while the app is running. Desktop notifications need an open browser tab. There are no push notifications to the phone.
- **A supplement, not a replacement**: Turmfalke doesn't replace a commercial threat-intelligence platform. It's a fast, private overview of public sources.

## Sharing with MISP or as STIX

Open a story and choose **Review & share…** next to Indicators. Turmfalke reads the full article and lists what it recognised: actors, malware, CVEs, ATT&CK techniques and indicators. **Nothing is shared until you press a button.**

- **Review**: untick what shouldn't go out, correct a value, or add one that was missed. Names that only appear in the full text, and products, start unticked. **Ignore** keeps a value from being offered again.
- **Detection**: tick it only for values your tools may alert on (`to_ids` in MISP, an `indicator` in STIX). It is always off at first, because articles also mention harmless and shared infrastructure.
- **TLP and tags**: say how far the story may be passed on, and add your own tags. A TLP level set in MISP itself is never changed.
- **Links**: actors, malware, ransomware groups and techniques are linked to MISP's galaxies, but only by MITRE ID or exactly the same name, and only if that is unambiguous. You see each link and can untick it; everything else is sent as text.
- **Warnings**: values on MISP's warning lists (well-known services, public DNS servers …) are marked. That is only a hint: nothing is unticked for you, and no warning doesn't mean a value is malicious. Enable the lists you want in MISP first.
- **Send to MISP** creates an unpublished event that only your organisation sees; you publish it in MISP. Sending the same story again updates that event. Attributes and tags you added in MISP stay. The review starts from what you sent last, and the story is marked **In MISP** in the list.
- **Download STIX** saves a STIX 2.1 file for OpenCTI and other tools.

Set up MISP under Settings → **Sharing** with its address and an API key. The title, link and entries you ticked are sent; your notes and the article text are not.

## Using it

A typical morning:

1. In the News tab, pick **Keyword matches**, sort by **Priority**, turn on **Unread only**.
2. Go through the articles with `j`/`k`. Opened articles count as read.
3. On a report, press `e`: pull the indicators from the full text and check them via the lookup links.
4. Press `s` to star what matters and add a note. **Starred** and **My notes** always show everything you marked, whatever the time window or **Unread only** say.
5. **Digest** produces Markdown with the day's matches, ready to paste into Teams, Slack or an email.
6. **Shift+A** marks the rest as read.
7. Work through the inbox in the Watches tab.

| Key | Action |
|---|---|
| `1` `2` `3` | News / Trends / Watches |
| `4` | Catalog (in Settings) |
| `,` | Settings |
| `j` `k` (or ↓ ↑) | next / previous article |
| `o` / Enter | open the article in a new tab |
| `s` | star |
| `m` | read / unread |
| `e` | indicators from the full text |
| `l` | indicator lookup |
| `/` | search articles |
| `u` | unread only on/off |
| `p` / `n` | sort by priority / newest first |
| `r` | fetch feeds now |
| `t` | light / dark |
| Shift+A | mark everything shown as read |
| Esc | close a dialog or the article |
| `?` | all shortcuts |

**Keyword lists** (Settings → Keyword lists): one term per line, same rules as the search (whole words, `prefix*`, `/regex/`, space = hyphen). **High** puts articles at the top and triggers desktop alerts, **Medium** goes into the digest, **Low** is only highlighted. **Test on last 7 days** shows right away what a list would match.

## iPhone and iPad

The layout adapts:
- **iPhone**: tabs at the bottom, filters in a drawer, articles full screen with a Back button.
- **iPad** (portrait, landscape and Split View): list and article side by side, profiles slide in from the right. With a keyboard all shortcuts work.

**When Turmfalke runs on your computer:**
1. Install Tailscale on your computer and on the iPhone/iPad, and sign in with the same account.
2. On your computer, open Settings → **Phone access** and turn on "Allow phone access".
3. Scan the QR code with the device's camera. That signs the device in.
4. In Safari, tap **Share → Add to Home Screen**. The icon then opens Turmfalke like a regular app.

Your computer has to be awake and Turmfalke running. For 24/7 use there's the homelab setup.

## Homelab (Docker + Tailscale)

This runs Turmfalke around the clock on a server at home, at `https://turmfalke.<your-tailnet>.ts.net` with a real HTTPS certificate. **No port is opened** on your home network.

Server already on your Tailscale network? See [Tailscale already runs on the server](#tailscale-already-runs-on-the-server) for a setup without a second Tailscale device.

`compose.yaml` starts two containers:
- **tailscale**: puts Turmfalke on your Tailscale network and provides the HTTPS certificate.
- **app**: Turmfalke itself, inside the Tailscale container's network. It is reachable only through Tailscale.

In this **server mode** every device signs in once with the token, including requests that look local.

**Once, in the Tailscale admin console** (login.tailscale.com):
1. **DNS**: turn on **MagicDNS** and **HTTPS Certificates**.
2. **Settings → Keys**: generate an **auth key**.

**On the server:**

```bash
git clone https://github.com/k0lj309/turmfalke.git
cd turmfalke
mkdir -p data                 # owned by your user (PUID/PGID in .env)
cp .env.example .env          # put the auth key in TS_AUTHKEY, set TZ and PUID/PGID (`id`)
docker compose up -d --build
docker compose logs app       # on first start this shows the sign-in link /auth?token=…
```

For a private fork, `git clone` on the server needs GitHub access there, e.g. `gh auth login` or a deploy key.

Open `https://turmfalke.<your-tailnet>.ts.net/auth?token=…` on your computer. The first HTTPS request can take a few seconds while the certificate is issued. Afterwards Settings → **Devices & sign-in** shows a QR code for your iPhone and iPad. In the Tailscale console you can set "Disable key expiry" on the `turmfalke` machine so it doesn't drop off the network.

**Bring your existing data**: in the local app, Settings → Data & backup → **Back up now**. Then copy the newest `data/backups/workbench-DATE.db` to the server as `data/workbench.db`, *before* the first `docker compose up`. Keyword lists, watches, read/starred, notes, settings and the ransomware history come along. Then quit the local app so only one copy fetches feeds.

**Day to day:**
- **Update**: `git pull && docker compose up -d --build`
- **Allow only one host name** (optional): `CTIWB_ALLOWED_HOSTS=turmfalke.<your-tailnet>.ts.net` in the app container's environment.
- **Backups**: include `data/` in your homelab backup.

### Signing in

Every device signs in once with the access token; afterwards the browser stays signed in.
- **First start**: `docker compose logs app` shows the link `…/auth?token=…`. Open it, or paste the token on the sign-in page.
- **Lost it**: `docker compose exec app turmfalke --print-token --db /data/workbench.db` prints it again.
- **More devices**: Settings → Devices & sign-in shows the link and a QR code for your phone.
- **Leaked**: "Sign out all devices" there, or `docker compose exec app turmfalke --new-token --db /data/workbench.db`, creates a new token and signs every device out.

### Tailscale already runs on the server

If the server is already on your Tailscale network, skip the Tailscale container and let the server's own Tailscale publish Turmfalke. No extra device appears in your tailnet. Use [`compose.host-tailscale.yaml`](compose.host-tailscale.yaml): the app listens only on `127.0.0.1:8765` of the server.

```bash
git clone https://github.com/k0lj309/turmfalke.git
cd turmfalke
mkdir -p data
cp .env.example .env          # set TZ and PUID/PGID; TS_AUTHKEY isn't needed
echo "COMPOSE_FILE=compose.host-tailscale.yaml" >> .env   # so plain `docker compose` uses it
docker compose up -d --build
sudo tailscale serve --bg --https=443 http://127.0.0.1:8765
```

Turmfalke is then at `https://<server>.<your-tailnet>.ts.net`. If `tailscale serve` prints "Serve is not enabled on your tailnet", open the link it shows, confirm, and run the command again. The first request takes up to half a minute while the certificate is issued. `tailscale serve --bg` survives reboots; `tailscale serve --https=443 off` removes it. Sign in as described above; updates work the same way.

## Backups

- **Automatic**: once a day Turmfalke copies the database and configuration to `data/backups/` and keeps the last 14 days. If the folder is empty, for example after a move, it backs up right away. Already backing up the computer or server another way? Turn it off under Settings → Data & backup → **Back up once a day**; existing backups stay until you delete them.
- **Manual**: Settings → Data & backup → **Back up now**.
- **Restore**: first verify the backup under Settings → Data & backup. Quit Turmfalke and move `data/workbench.db` together with its `-wal` and `-shm` files to a safe folder. Copy the verified `workbench-DATE.db` to `data/workbench.db`, start Turmfalke and check the article and watch counts.
- **Export / import**: Settings → Data & backup saves settings, feeds, keyword lists and watches as JSON, without articles. Imports match keyword lists by name and translate exported IDs for builder watches. A referenced list cannot be removed while a watch uses it, even when paused. Settings, feeds, lists and watches are committed together. An invalid watch, ambiguous list name or missing mapping cancels the import. The import reports skipped feeds and lists each skipped watch with the same name and kind as an existing one. Older exports without list IDs need a fresh export if they contain list-based watches.

## Project layout and development

Python 3.11+ with FastAPI, SQLite, httpx and feedparser. The interface is plain JavaScript with no build step and no external libraries. The Python package is called `cti_workbench` and the database file `workbench.db` for historical reasons.

| File | Purpose |
|---|---|
| `src/cti_workbench/main.py` | web server, API, sign-in, fetch loop |
| `fetcher.py` | feeds, KEV, EPSS, full-text fetches (with the private-network guard) |
| `matching.py` | keyword lists, points, duplicates |
| `catalog.py` | local overrides, collections and recognition settings |
| `entities.py` | actors, malware, ransomware groups and products with aliases |
| `trends.py` | trend counts and profile pages |
| `ransomware.py` | victims from ransomware.live |
| `sharing.py` | review drafts, MISP events, STIX 2.1 export |
| `watches.py` | watches: search language, checks after every fetch, full-text option |
| `explanations.py`, `inbox.py` | why an alert matched; inbox filters, counts and read state |
| `catalog_api.py`, `configuration.py` | catalog routes; configuration export and import |
| `health.py` | feed health: broken, empty and quiet feeds |
| `ioc.py` | indicators from text and HTML |
| `remote.py`, `backup.py`, `settings.py`, `db.py` | device access, backups, settings, database |
| `static/` | interface: `app.js` (News, tabs, start-up), `settings.js` and `admin.js` (Settings), `indicators.js` (indicators and the lookup), `articles.js`, `trends.js`, `watches.js`, `querybuilder.js`, `catalog.js`, `tools.js` (lookup services), `style.css` |
| `Dockerfile`, `compose.yaml`, `deploy/` | homelab setup |
| `tests/` | tests |

```bash
uv run pytest
```

Run the optional Chromium tests against temporary databases at desktop and mobile widths. The first command downloads the browser.

```bash
uv run --group browser playwright install chromium
uv run --group browser pytest browser_tests
```

The screenshots and the GIF in `docs/screenshots/` show real public reports from the feeds. The watches in them are examples. `uv run --group browser python scripts/screenshots.py` records them again from a fresh demo instance (needs network access and ffmpeg), and `scripts/render_icons.py` renders the app icons from `static/logo.svg`.

## Updates and releases

Turmfalke never checks for updates by itself. To hear about new versions, choose **Watch → Custom → Releases** on GitHub. What changed is in the [changelog](CHANGELOG.md) and on the [releases page](https://github.com/k0lj309/turmfalke/releases); the version you run is at the bottom of the shortcut help (`?`).

- **Update locally**: `git pull`, then start Turmfalke again. Your data in `data/` stays as it is.
- **Update the homelab**: `git pull && docker compose up -d --build`.
- **Versions**: while on 0.x, the middle number goes up for new features or visible changes (0.2.0) and the last one for fixes (0.1.1). Release notes say when an update needs a manual step.

**Cutting a release** (maintainers): add the changes under "Unreleased" in `CHANGELOG.md`, then run `uv run python scripts/release.py X.Y.Z` on a clean `main`. It sets the version, dates the changelog, tags `vX.Y.Z` and pushes; GitHub Actions runs the tests and publishes the release with those notes.

## Contributing

Bug reports, feed suggestions and new aliases for the catalog are welcome as GitHub issues. For code changes, please open an issue first and run `uv run pytest` (and the browser tests for interface changes) before a pull request. New sources must be public and free to use, without accounts or API keys.

**Security problems**: please report them privately through GitHub's *Report a vulnerability* (Security tab) instead of a public issue.

## License

[MIT](LICENSE). Articles, advisories and reports belong to their publishers; Turmfalke only reads their public feeds and stores them on your machine. Ransomware victim data comes from [ransomware.live](https://www.ransomware.live/) and is subject to its terms; credit the source and ask its owner before any commercial use.
