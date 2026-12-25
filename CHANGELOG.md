# Changelog

All notable changes to Turmfalke. Versions follow [Semantic Versioning](https://semver.org/): while on 0.x, the middle number goes up for new features or visible changes and the last one for fixes.

## Unreleased

## 0.2.0 – 2026-12-25

- New: **Review & share**. From a story's Indicators section you can check, correct, add and drop actors, malware, CVEs, techniques and indicators, then send them to MISP as an unpublished draft or download them as a STIX 2.1 file. Nothing is shared without your click, and nothing is marked for detection unless you tick it. It covers TLP and tags, links names to MISP galaxies when the match is unambiguous, and marks values on MISP's warning lists. Set up MISP under Settings → Sharing.

- The interface accent is now a warm amber instead of rust-orange: tabs, buttons, the unread dot, links in the dark theme, the logo and the app icons. Priority, KEV and warning colours are unchanged.

- Reading a story updates every unread number at once: the tiles, the sidebar, the source picker and the News tab, including folded duplicates. Stars, notes, "Mark all read" and stories opened from Trends do the same.
- Fixed: when a fetch finished while the cursor was in a text field, the new stories stayed hidden until the next fetch. They now appear within a minute of leaving the field.
- Fixed: opening a CVE from Trends showed an empty list if you had already read its stories and "Unread only" was on. It now shows all of them. Other lists that are empty because of "Unread only" offer a "Show read stories" button.
- Fixed: after an update, browsers could keep showing an old logo or icon.
- Fixed: Starred and My notes hid stories outside the chosen time window, or already read ones with "Unread only" on, as if they were gone. Both now always show everything you starred or noted, including from excluded sources.
- If "read" or a star can't be saved, Turmfalke says so and shows the saved state again.

## 0.1.4 – 2026-12-21

- Automatic daily backups can be turned off (Settings → Data & backup → Back up once a day). "Back up now" still works, and existing backups are kept.

## 0.1.3 – 2026-12-21

- Texts that assumed a local install now also fit a server: the blocked-notifications hint names "this site" instead of 127.0.0.1, Settings → Data says where the database lives, and the lookup says nothing goes to an outside service until you click a link.
- Trends profiles: a story's time and its arrow stay together at the end of the line.
- Watches on the phone: "From" and "To" stay next to their date fields.

## 0.1.2 – 2026-12-21

- News remembers your last choices per browser: Unread only, grouping, time window, sort and view no longer reset on reload. The start settings (now "Defaults for a new browser") apply to a browser that has no saved choices yet.
- Trends profiles: a story title opens the original article in a new tab right away and marks it read; the arrow next to it still shows it in News.
- Trends: with a profile open or at higher zoom, the summary keeps a full row and the controls wrap below it instead of squeezing the text.

- Fixed: after moving the database to another machine, the daily backup could wait up to a day because the copied database said it had just been backed up. Turmfalke now looks at the backups actually in its folder, and Settings → Data shows their real time.
- Fixed: a database from an older version showed the CISA KEV catalog as "Not fetched yet" for up to 12 hours although it was loaded.

## 0.1.1 – 2026-12-21

- `compose.host-tailscale.yaml` and a README section for servers that already run Tailscale: no extra Tailscale device, HTTPS through `tailscale serve`.
- README: one "Signing in" section explaining where to find the access token.
- Maintenance: the interface code is split up. Settings live in `settings.js` and the indicator display and lookup in `indicators.js`; `app.js` shrank from about 1,270 to 720 lines. Nothing changes for users.

## 0.1.0 – 2026-12-20

First public release.

- **News**: about 35 public feeds (news, CERTs, research) in one list, ranked by your keyword lists and CISA KEV, with duplicates folded and a "why you're seeing this" for every story.
- **Trends**: the most-named actors, malware, ransomware groups, vendors and CVEs over 7–90 days, a heatmap, and profiles with sources, aliases and indicators from full reports.
- **Ransomware victims** from the ransomware.live RSS feed, filtered by country and group.
- **Watches**: query builder, text search, actor/malware, ransomware victims (including your own company, supplier or domain names) and CISA KEV, with one inbox and desktop notifications.
- **Catalog** (in Settings) of 174 actors, malware families, ransomware groups and products with about 400 aliases, editable locally.
- **Indicator lookup** for defanged IPs, domains, URLs, hashes, CVEs and ATT&CK IDs with links to about 35 lookup services.
- Feed health checks, daily backups, configuration export/import, phone access and a Docker + Tailscale homelab setup.
