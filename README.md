# CTI Workbench

A personal, local helper for daily threat-intel work. It has three parts:

- **News**: about 35 security news, CERT and vendor-research feeds in one list, filtered by your own keyword lists. High-priority matches and CVEs from CISA's Known Exploited Vulnerabilities (KEV) catalog go to the top. When several sites cover the same story, it appears once.
- **Toolbox**: paste any text and get every indicator in it (IPs, domains, URLs, hashes, CVEs, ATT&CK IDs, ASNs, emails), with one-click lookups in VirusTotal, urlscan, Shodan and other services. It also has small decode and convert utilities and a directory of about 55 tools.
- **Admin**: everything adjustable, saved automatically.
  - **General**: refresh interval, how long articles are kept, what the app shows when it opens, mark-read behaviour, how duplicate stories are grouped, theme.
  - **Alerts & digest**: which priorities trigger desktop alerts (and whether KEV CVEs do), and what goes into the digest.
  - **Keyword lists** and **Feeds**: edit, test and add.
  - **Lookups & tools**: hide lookup services you don't use, add your own (e.g. an internal SIEM search, `https://siem/search?q={e}`), add your own links to the Toolbox.
  - **Data & backup**: stats, export/import your whole setup as JSON, maintenance (reload KEV, compact the database, delete old articles).

It runs only on your machine (`127.0.0.1`), uses only public sources, and stores everything in one SQLite file in `data/`.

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

Turn on **🔔 Alerts** to get a desktop notification when a new HIGH-priority match or KEV CVE comes in. This works while the tab is open.

Press `?` in the app to see all keyboard shortcuts.

## Keyword syntax

- One term per line. Matching ignores case and only matches whole words, so `SAP` does not match "asap".
- Spaces and hyphens are interchangeable: `zero-day` also matches "zero day".
- `lockbit*` is a prefix match. It finds LockBit, LockBit3.0 and so on.
- `/apt\d+/` is a regular expression.
- Priority **High** pushes articles to the top and triggers alerts. **Medium** goes into the digest. **Low** is only highlighted.

Edit the lists marked "(edit me)" so they cover your tech stack and sector.

## Notes

- Domains and URLs in articles are picked up only when the article defangs them (`evil[.]com`). Otherwise every news page would produce dozens of harmless domains. The Toolbox has no such filter and extracts everything you paste.
- Articles older than 60 days are deleted, unless you starred them or wrote a note.
- Writing to the API requires an `X-CTIWB` header, and only requests sent to localhost are answered. Other websites open in your browser therefore can't change your data.

## Tests

```bash
uv run pytest
```
