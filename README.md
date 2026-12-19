# CTI Workbench

Ein persönliches Werkzeug für die tägliche Threat-Intelligence-Arbeit. Es sammelt Security-News, CERT-Meldungen und Hersteller-Research an einem Ort und sortiert sie nach deinen Stichworten. Es zeigt, welche Akteure und Schwachstellen gerade Thema sind, und meldet sich, wenn etwas Neues zu deinen gespeicherten Suchen passt.

- Nutzt **nur öffentliche Quellen**. Kein Konto, kein API-Schlüssel, keine Anbindung an kommerzielle TI-Plattformen.
- Läuft **lokal auf deinem Mac** (`127.0.0.1`) oder **im eigenen Homelab**, erreichbar nur über dein privates Tailscale-Netz.
- **Alle Daten liegen in einer SQLite-Datei** (`data/workbench.db`). Es gibt keine Telemetrie und keine Cloud.

![Alarm-Eingang mit Treffern aus mehreren Watches](docs/screenshots/watches-inbox.png)

## Inhalt

- [Was es kann](#was-es-kann)
- [Schnellstart](#schnellstart)
- [So sieht ein Alarm aus](#so-sieht-ein-alarm-aus)
- [So funktioniert es](#so-funktioniert-es)
- [Transparenz: welche Daten wohin gehen](#transparenz-welche-daten-wohin-gehen)
- [Sicherheit](#sicherheit)
- [Grenzen](#grenzen)
- [Bedienung](#bedienung)
- [iPhone und iPad](#iphone-und-ipad)
- [Homelab (Docker + Tailscale)](#homelab-docker--tailscale)
- [Backups](#backups)
- [Projektaufbau und Entwicklung](#projektaufbau-und-entwicklung)

## Was es kann

Die App hat vier Tabs.

**News**: rund 35 Feeds in einer Liste, nach Priorität sortiert.
- Quellen: Nachrichtenseiten (BleepingComputer, The Record, heise Security …), CERTs (CISA, CERT-Bund, CERT.at, NCSC UK, SANS ISC) und Research-Blogs (Unit 42, Talos, Google Threat Intelligence, Microsoft, CrowdStrike, Sekoia …).
- Deine **Keyword-Listen** entscheiden, was oben steht. Artikel mit CVEs aus dem **CISA-KEV-Katalog** (aktiv ausgenutzte Lücken) kommen immer nach oben.
- Dieselbe Geschichte von mehreren Seiten erscheint einmal.
- Jeder Artikel zeigt, **warum** er markiert ist, welche Akteure und Produkte er nennt, und seine Indikatoren (IPs, Domains, Hashes, CVEs) mit Links zu rund 35 Lookup-Diensten.

![News-Ansicht mit geöffnetem Artikel](docs/screenshots/news.png)

**Trends** hat zwei Ansichten:
- **What's trending**: welche Akteure, Malware, Ransomware-Gruppen, Hersteller und CVEs in 7, 14 oder 30 Tagen am häufigsten vorkommen, mit Verlaufskurve und „rising“/„new“-Markierung. Ein Klick auf einen Namen öffnet sein **Profil**: Alias-Namen, Herkunft, MITRE-Link, alle Artikel, häufig gemeinsam genannte Namen und, auf Knopfdruck, ATT&CK-Techniken und Indikatoren aus den Volltexten.
- **Ransomware victims**: Opfer von Leak-Seiten (Daten von ransomware.live), gefiltert nach deinen Ländern (Standard: DE, AT, CH), Branche und Gruppe.

| What's trending | Ransomware victims |
|---|---|
| ![Trends](docs/screenshots/trends.png) | ![Ransomware-Opfer](docs/screenshots/ransomware.png) |

**Watches**: gespeicherte Suchen, die dich alarmieren. Siehe [So sieht ein Alarm aus](#so-sieht-ein-alarm-aus).

**Admin**: alle Einstellungen, Keyword-Listen, Feeds, Lookup-Dienste, Gerätezugang, Backups, Export/Import.

**Überall** gibt es die **Indikator-Suche** (Taste `L`). Füge einen Indikator, einen ganzen Bericht oder ein Log ein, auch mit entschärften Werten wie `evil[.]com`. Du bekommst jede IP, Domain, URL, jeden Hash, CVE, jede ATT&CK-ID, ASN und E-Mail-Adresse darin, mit Lookup-Links und „Kopieren“ / „Entschärft kopieren“.

## Schnellstart

Du brauchst [uv](https://docs.astral.sh/uv/). uv besorgt Python 3.11 oder neuer automatisch.

```bash
git clone https://github.com/k0lj309/monitoring-cti-dashboard.git
cd monitoring-cti-dashboard
uv run cti-workbench          # öffnet http://127.0.0.1:8765
```

Der erste Abruf aller Feeds dauert etwa 30 Sekunden. Danach ruft die App alle 20 Minuten ab, solange sie läuft (einstellbar unter Admin → General).

Optionen: `--port 8765`, `--no-browser`, `--db pfad/zur/datei.db`, `--refresh-minutes N`.

**Als Erstes anpassen**: Unter Admin → **Keyword lists** sind „My tech stack (edit me)“ und „My sector (edit me)“ Platzhalter. Trag dort eure Produkte und eure Branche ein. Danach lohnen sich drei Watches: deine Hersteller bei KEV, deine Länder und Branche bei den Ransomware-Opfern, und die Akteure, die für euch am wichtigsten sind.

## So sieht ein Alarm aus

Eine **Watch** ist eine gespeicherte Suche. Bringt ein Abruf etwas Neues, das passt, landet es im **Eingang** des Watches-Tabs. Die Zahl am Tab zeigt die ungelesenen Treffer.

Jeder Treffer zeigt:
- den **Titel**: die Schlagzeile, bei Ransomware „Opfer – Gruppe“, bei KEV die CVE mit Namen
- **welche Watch** angeschlagen hat, mit ihrem Symbol
- **die Quelle** (Feed, Leak-Seite oder CISA KEV) und Details wie Kategorie, Land oder Branche
- **wann** es passiert ist

Ein gelber Punkt heißt ungelesen. Ein Klick öffnet den Artikel im News-Tab, den Leak-Post oder die CVE-Suche und markiert den Treffer als gelesen. Mit dem Haken markierst du ihn gelesen, ohne ihn zu öffnen.

Ist die **Glocke** oben rechts an, kommt zusätzlich eine **Desktop-Benachrichtigung** des Browsers. Ihr Titel ist der Titel des Treffers, darunter steht „Watch: ‹Name› · ‹Quelle›“. Ein Klick darauf öffnet den Watches-Tab. Das funktioniert, solange die App in einem Browser-Tab offen ist. Push-Benachrichtigungen aufs Handy gibt es bewusst nicht. Dort siehst du die Zahl am Tab, wenn du die App öffnest.

| Auf dem iPhone | Watch anlegen und testen |
|---|---|
| ![Alarme auf dem iPhone](docs/screenshots/phone-alerts.png) | ![Watch-Editor mit Testergebnis](docs/screenshots/watch-editor.png) |

### Arten von Watches

| Art | Schlägt an, wenn … | Beispiel |
|---|---|---|
| **Search** | ein neuer Artikel zur Suche passt | `(Fortinet OR FortiGate) AND (zero-day OR "actively exploited") -webinar` |
| **Actor / malware** | ein neuer Artikel den Namen oder einen Alias nennt; bei Ransomware-Gruppen auch neue Opfer auf der Leak-Seite | APT28, Akira, ClickFix, Fortinet |
| **Ransomware victims** | ein neues Opfer zu Land, Branche, Gruppe oder Name passt | DE, AT, CH · Manufacturing |
| **CISA KEV** | CISA eine passende CVE, einen Hersteller oder ein Produkt in den KEV-Katalog aufnimmt | `Fortinet`, `Citrix NetScaler`, `CVE-2026-12345` |

Anlegen kannst du Watches mit **+ New watch** im Watches-Tab oder über die **Watch**-Knöpfe: neben der News-Suche (übernimmt den Suchtext), auf jedem Akteursprofil und auf der Ransomware-Seite (übernimmt die Filter). **Test on the last 30 days** zeigt vor dem Speichern, was die Watch gefunden hätte.

**Suchsyntax**:
- Wörter treffen nur ganze Wörter, Groß- und Kleinschreibung egal. `zero-day` findet auch „zero day“.
- `"genaue Phrase"`, `präfix*`
- `AND` (oder einfach ein Leerzeichen), `OR`, `NOT` oder `-wort`. Operatoren in Großbuchstaben.
- `( )` zum Gruppieren, `title:wort` sucht nur in der Überschrift, `/regex/` für alles andere.
- Eine fehlerhafte Suche bekommt eine verständliche Meldung, statt still nichts zu finden.

## So funktioniert es

### Ein Abruf, Schritt für Schritt

```mermaid
flowchart LR
    A[Timer: alle 20 min<br/>oder Refresh-Knopf] --> B[Feeds<br/>parallel abrufen]
    B --> C[Neue Artikel speichern]
    C --> D[CISA KEV<br/>höchstens alle 12 h]
    D --> E[ransomware.live<br/>neue Leak-Posts]
    E --> F[Watches prüfen<br/>neue Treffer in den Eingang]
    F --> G[Backup<br/>einmal pro Tag]
```

1. **Feeds**: bis zu 8 gleichzeitig. Die App schickt `If-None-Match` / `If-Modified-Since` mit, damit unveränderte Feeds nichts neu übertragen. Jeder Artikel wird einmal gespeichert, eindeutig pro Feed und Link. Hat ein Eintrag kein Datum, gilt der Zeitpunkt des ersten Abrufs.
2. **KEV**: Der komplette KEV-Katalog von CISA (JSON) wird höchstens alle 12 Stunden geladen. Die App merkt sich, wann jede CVE zum ersten Mal auftauchte.
3. **Ransomware**: die neuesten Opfer bei jedem Abruf, dazu alle 12 Stunden die Liste des laufenden Monats. Auch hier merkt sich die App, wann ein Opfer zum ersten Mal auftauchte.
4. **Watches**: Jede aktive Watch prüft nur, was seit ihrem letzten Lauf neu dazugekommen ist. Jeder Treffer kommt nur einmal in den Eingang. Der allererste KEV-Download, die Vorgeschichte eines neu hinzugefügten Feeds und Artikel, die älter als eine Woche sind, lösen nie Alarme aus. Eine neue Watch überschwemmt dich also nicht mit Altem.
5. **Backup**: einmal pro Tag (siehe [Backups](#backups)).

### Warum ein Artikel oben steht

Jeder Artikel bekommt Punkte:

| Grund | Punkte |
|---|---|
| Treffer in einer Keyword-Liste mit Priorität **High** | 100 |
| … **Medium** | 10 |
| … **Low** | 1 |
| Der Treffer steht in der Überschrift | Punkte dieser Liste × 2 |
| Der Artikel nennt eine CVE aus dem KEV-Katalog | +50 |

Die Sortierung „Priority“ ordnet nach Punkten, bei Gleichstand nach Datum. Die Stufe (High / Medium / Low) ist die höchste Priorität unter den getroffenen Listen. Eine KEV-CVE macht einen Artikel immer zu **High**. Oben im Artikel steht „Why you're seeing this“: welche Liste mit welchen Wörtern getroffen hat.

**Duplikate**: Zwei Artikel aus *verschiedenen* Quellen gelten als dieselbe Geschichte, wenn sie innerhalb von 72 Stunden erschienen sind und dazu:
- in der Überschrift dieselbe CVE nennen, oder
- sich in der Überschrift genug Wörter teilen: mindestens 3 gemeinsame Wörter und mindestens 50 % Überschneidung, ohne Füllwörter wie „new“, „attack“ oder „security“.

Zeitfenster und Schwelle sind unter Admin → General einstellbar.

### Wie Akteure, Malware und Produkte erkannt werden

Eine fest eingebaute, kuratierte Liste kennt **174 Namen mit rund 400 Alias-Namen**: 68 Akteure, 42 Malware-Familien, 30 Ransomware-Gruppen und 34 Hersteller/Produkte. Bei den staatlichen Akteuren aus China, Russland, Iran und Nordkorea sind die Namen enthalten, die Microsoft, CrowdStrike, Mandiant, Unit 42, Proofpoint und andere Hersteller verwenden. „Forest Blizzard“, „Fancy Bear“ und „UAC-0001“ zählen also alle für APT28.

Damit keine Fehltreffer entstehen:
- Es zählen nur ganze Wörter.
- Namen, die auch normale Wörter sind, zählen nur mit Zusatz: „Play ransomware“ statt „Play“.
- Microsofts alte Namen sind chemische Elemente (ZINC, MERCURY, IRIDIUM). Sie zählen nur in genau dieser Schreibweise und nicht als Teil eines großgeschriebenen Firmennamens wie „MERCURY DRUG CORPORATION“.
- Die Liste steht in [`entities.py`](src/cti_workbench/entities.py) und lässt sich dort erweitern. Ein Test stellt sicher, dass jeder Alias nur zu einem Namen gehört.

### Wie Trends gezählt werden

- Gezählt werden Artikel, die einen Namen in Überschrift oder Zusammenfassung nennen.
- **Höchstens 3 Artikel pro Quelle** zählen je Name. Eine Quelle, die jedes Kernel-Advisory einzeln postet, kann so den Trend nicht bestimmen.
- Ransomware-Leak-Posts zählen nicht zu den News-Trends, sondern im Opfer-Tracker.
- **„Rising“/„new“ und Prozentangaben** erscheinen erst, wenn genug Verlauf zum Vergleich da ist: zwei volle Zeiträume an gesammelten Daten. Vorher sagt die App, dass der Verlauf noch zu kurz ist.

### Indikatoren

- **In Artikeln** zählen Domains und URLs nur, wenn sie entschärft geschrieben sind (`evil[.]com`, `hxxp://`). Sonst würde jede News-Seite Dutzende harmlose Domains liefern. IPs, Hashes, CVEs usw. werden immer erkannt.
- **Die Indikator-Suche (`L`)** hat diesen Filter nicht und findet alles, was du einfügst.
- **Den Volltext eines Artikels** lädt die App erst, wenn du ihn anforderst: `E` bzw. „Extract from full article“, oder „Read reports“ auf einem Profil.

## Transparenz: welche Daten wohin gehen

Die App sendet **nichts** an Hersteller, Analytics-Dienste oder an den Entwickler. Es gibt keine Konten und keine Telemetrie. Ausgehende Verbindungen gibt es nur in diesen Fällen:

| Ziel | Wann | Was übertragen wird |
|---|---|---|
| Die Feeds (Liste unter Admin → Feeds) | bei jedem Abruf | ein normaler Abruf der Feed-Adresse. User-Agent: `cti-workbench/0.1 (personal RSS reader)`. Keine Cookies. |
| CISA (`cisa.gov`) | höchstens alle 12 Stunden | Abruf des öffentlichen KEV-Katalogs |
| ransomware.live (`api.ransomware.live`) | bei jedem Abruf, dazu alle 12 Stunden die Monatsliste | Abruf öffentlicher Opferlisten |
| FIRST EPSS (`api.first.org`) | wenn du einen Artikel mit CVEs öffnest; das Ergebnis wird 24 Stunden zwischengespeichert | **nur die CVE-IDs**, z. B. `CVE-2026-1234` |
| Die Webseite eines Artikels | nur wenn du den Volltext anforderst (`E`, „Read reports“) | Abruf der Artikel-URL. Nur öffentliche Internet-Adressen, niemals dein Heimnetz. |
| Lookup-Dienste (VirusTotal, Shodan, urlscan …) | **nur wenn du auf einen Link klickst** | der Indikator steckt im Link, den dein Browser öffnet |
| Tailscale | nur bei Handy-Zugang oder Homelab | verbindet deine Geräte untereinander. Die Inhalte sind Ende-zu-Ende-verschlüsselt (WireGuard); Tailscale selbst sieht sie nicht. |

Was du in die Indikator-Suche einfügst, **bleibt lokal**. Es verlässt den Rechner nur, wenn du auf einen Lookup-Link klickst. Öffnest du einen Link aus der App, erfährt die Zielseite nicht, woher du kommst: Die App sendet `Referrer-Policy: no-referrer`.

### Was gespeichert wird

Alles steht in `data/workbench.db`, im Projektordner bzw. im Docker-Volume:

| Daten | Wie lange |
|---|---|
| Artikel (Titel, Link, Zusammenfassung, gelesen/markiert, deine Notizen, Volltext falls geladen) | 60 Tage (einstellbar 7–730). Markierte Artikel und Artikel mit Notiz bleiben. |
| Feeds, Keyword-Listen, Watches, Einstellungen, Zugangs-Token für Geräte | bis du sie änderst oder löschst |
| Watch-Treffer | gelesene 90 Tage, ungelesene bis du sie liest |
| KEV-Katalog / EPSS-Werte | KEV immer aktuell und vollständig / EPSS als 24-Stunden-Cache |
| Ransomware-Opfer | 400 Tage |
| Backups (`data/backups/`) | die letzten 14 Tage |

Der Browser speichert nur Ansichtseinstellungen (Filter, Sortierung, Theme, Trends-Modus) und das Anmelde-Cookie.

Der Ordner `data/` ist von git ausgeschlossen (`.gitignore`). Deine Daten landen also nie im Repository.

## Sicherheit

- **Lauscht nur lokal**: Auf dem Mac nur auf `127.0.0.1`. Den Handy-Zugang gibt es nur über die Tailscale-Adresse, nie im WLAN oder Firmennetz.
- **Anmeldung per Token**: Jedes Gerät außer dem Mac selbst meldet sich einmal mit einem Token an (192 Zufallsbits) und bekommt ein `HttpOnly`-/`SameSite=Strict`-Cookie. Falsche Versuche werden um eine Sekunde verzögert. Im Homelab muss sich jedes Gerät anmelden. „Sign out all devices“ erzeugt ein neues Token.
- **Schutz gegen fremde Webseiten**: Andere Webseiten in deinem Browser können nichts ändern, denn Schreibzugriffe brauchen einen eigenen Header (`X-CTIWB`), und unbekannte Host-Namen werden abgewiesen (Schutz gegen DNS-Rebinding).
- **Feed-Inhalte werden nie als HTML eingefügt**, sondern nur als Text angezeigt. Dazu kommen eine strenge Content-Security-Policy, `X-Frame-Options: DENY` und `nosniff`.
- **Kein Zugriff aufs eigene Netz**: Volltext-Abrufe gehen nur an öffentliche Adressen. Ein Link in einem Feed kann also nicht deinen Router, dein NAS oder die App selbst erreichen, auch nicht über Weiterleitungen.

## Grenzen

Damit du weißt, worauf du dich verlassen kannst und worauf nicht:

- **Nur Überschrift und Zusammenfassung**: Die Erkennung sieht das, was der Feed liefert, meist einen kurzen Teaser. Was erst tief im Artikel steht, wird übersehen, außer du lädst den Volltext.
- **Die Namensliste ist kuratiert**: Neue Gruppen erkennt die App erst, wenn sie in `entities.py` eingetragen sind. Generische Wörter wie „Russian“ oder „China-nexus“ werden bewusst keinem Akteur zugeordnet.
- **Ransomware-Daten sind Behauptungen von Kriminellen**: Sie stammen von Leak-Seiten (über ransomware.live). Sie sind nicht geprüft, können doppelt, falsch oder verspätet sein.
- **Trends brauchen Verlauf**: In den ersten Wochen gibt es noch keine Vergleichswerte.
- **Alarme nur bei laufender App**: Watches werden bei jedem Abruf geprüft, also nur, solange die App läuft. Desktop-Benachrichtigungen kommen nur bei offenem Browser-Tab. Es gibt keine Push-Benachrichtigungen aufs Handy.
- **Ergänzung, kein Ersatz**: Die App ersetzt keine kommerzielle Threat-Intelligence-Plattform. Sie ist ein schneller, privater Überblick über öffentliche Quellen.

## Bedienung

Ein typischer Morgen:

1. Im News-Tab die Ansicht **Keyword matches** wählen, nach **Priority** sortieren, **Unread only** an.
2. Mit `j`/`k` durch die Artikel gehen. Geöffnete Artikel gelten als gelesen.
3. Bei einem Bericht `e` drücken: Indikatoren aus dem Volltext holen und über die Lookup-Links weiter prüfen.
4. Mit `s` Wichtiges markieren und eine Notiz dazuschreiben.
5. **Digest** erzeugt Markdown mit den Treffern des Tages, fertig zum Einfügen in Teams, Slack oder eine E-Mail.
6. Mit **Shift+A** den Rest als gelesen markieren.
7. Im Watches-Tab den Eingang abarbeiten.

| Taste | Aktion |
|---|---|
| `1` `2` `3` `4` | News / Trends / Watches / Admin |
| `j` `k` (oder ↓ ↑) | nächster / vorheriger Artikel |
| `o` / Enter | Artikel im neuen Tab öffnen |
| `s` | markieren |
| `m` | gelesen / ungelesen |
| `e` | Indikatoren aus dem Volltext |
| `l` | Indikator-Suche |
| `/` | Artikel durchsuchen |
| `u` | nur ungelesene an/aus |
| `p` / `n` | nach Priorität / neueste zuerst |
| `r` | Feeds jetzt abrufen |
| `t` | hell / dunkel |
| Shift+A | alles Angezeigte als gelesen |
| Esc | Dialog oder Artikel schließen |
| `?` | alle Tastenkürzel |

**Keyword-Listen** (Admin → Keyword lists): ein Begriff pro Zeile, dieselben Regeln wie bei der Suche (ganze Wörter, `präfix*`, `/regex/`, Leerzeichen = Bindestrich). **High** bringt Artikel nach oben und löst Desktop-Alarme aus, **Medium** kommt in den Digest, **Low** wird nur hervorgehoben. **Test on last 7 days** zeigt sofort, was eine Liste treffen würde.

## iPhone und iPad

Die Oberfläche passt sich an:
- **iPhone**: Tabs unten, Filter in einer Schublade, Artikel als Vollbild mit Zurück-Knopf.
- **iPad** (hoch, quer und Split View): Liste und Artikel nebeneinander, Profile gleiten von rechts herein. Mit Tastatur funktionieren alle Tastenkürzel.

**Wenn die App auf dem Mac läuft:**
1. Tailscale auf dem Mac und auf iPhone/iPad installieren und mit demselben Konto anmelden.
2. Auf dem Mac unter Admin → **Phone access** „Allow phone access“ einschalten.
3. Den QR-Code mit der Kamera des Geräts scannen. Das meldet das Gerät an.
4. In Safari **Teilen → Zum Home-Bildschirm**. Das Symbol öffnet die App dann wie eine normale App.

Der Mac muss wach sein und die App laufen. Für Dauerbetrieb gibt es das Homelab.

## Homelab (Docker + Tailscale)

Damit läuft die Workbench rund um die Uhr auf einem Server zu Hause, erreichbar unter `https://cti.<dein-tailnet>.ts.net` mit echtem HTTPS-Zertifikat. Im Heimnetz wird **kein Port geöffnet**.

`compose.yaml` startet zwei Container:
- **tailscale**: bringt die App in dein Tailscale-Netz und stellt das HTTPS-Zertifikat.
- **app**: die Workbench, im Netzwerk des Tailscale-Containers. Sie ist nur über Tailscale erreichbar.

In diesem **Server-Modus** meldet sich jedes Gerät einmal mit dem Token an, auch Anfragen, die lokal aussehen.

**Einmalig in der Tailscale-Admin-Konsole** (login.tailscale.com):
1. **DNS**: **MagicDNS** und **HTTPS Certificates** einschalten.
2. **Settings → Keys**: einen **Auth Key** erzeugen.

**Auf dem Server:**

```bash
git clone https://github.com/k0lj309/monitoring-cti-dashboard.git cti-workbench
cd cti-workbench
mkdir -p data                 # gehört deinem Benutzer (PUID/PGID in .env)
cp .env.example .env          # Auth Key bei TS_AUTHKEY eintragen, TZ und PUID/PGID (`id`) setzen
docker compose up -d --build
docker compose logs app       # zeigt beim ersten Start den Anmelde-Link /auth?token=…
```

Das Repository ist privat: Für `git clone` auf dem Server brauchst du dort einen Zugang zu GitHub, z. B. `gh auth login` oder einen Deploy Key.

Öffne `https://cti.<dein-tailnet>.ts.net/auth?token=…` auf dem Mac. Die erste HTTPS-Anfrage kann ein paar Sekunden dauern, weil das Zertifikat ausgestellt wird. Danach zeigt Admin → **Devices & sign-in** einen QR-Code für iPhone und iPad. In der Tailscale-Konsole kannst du für die Maschine `cti` „Disable key expiry“ setzen, damit sie nicht aus dem Netz fällt.

**Daten vom Mac mitnehmen**: In der Mac-App Admin → Data & backup → **Back up now**. Dann die neueste `data/backups/workbench-DATUM.db` als `data/workbench.db` auf den Server kopieren, *vor* dem ersten `docker compose up`. Keyword-Listen, Watches, gelesen/markiert, Notizen, Einstellungen und die Ransomware-Historie kommen mit. Danach die Mac-App beenden, damit nur eine Kopie Feeds abruft.

**Im Alltag:**
- **Aktualisieren**: `git pull && docker compose up -d --build`
- **Token vergessen**: `docker compose exec app cti-workbench --print-token --db /data/workbench.db`
- **Alle Geräte abmelden**: Admin → Devices & sign-in, oder `docker compose exec app cti-workbench --new-token --db /data/workbench.db`
- **Nur einen Host-Namen erlauben** (optional): `CTIWB_ALLOWED_HOSTS=cti.<dein-tailnet>.ts.net` in der Umgebung des app-Containers.
- **Backups**: `data/` in dein Homelab-Backup aufnehmen.

## Backups

- **Automatisch**: Einmal am Tag kopiert die App Datenbank und Konfiguration nach `data/backups/` und behält die letzten 14 Tage. Ist der Ordner leer, etwa nach einem Umzug, sichert sie sofort.
- **Von Hand**: Admin → Data & backup → **Back up now**.
- **Wiederherstellen**: App beenden, `workbench-DATUM.db` über `data/workbench.db` kopieren, App starten.
- **Export / Import**: Admin → Data & backup speichert Einstellungen, Feeds, Keyword-Listen und Watches als JSON, ohne Artikel. Gut zum Übertragen auf einen anderen Rechner.

## Projektaufbau und Entwicklung

Python 3.11+ mit FastAPI, SQLite, httpx und feedparser. Die Oberfläche ist reines JavaScript ohne Build-Schritt und ohne externe Bibliotheken.

| Datei | Aufgabe |
|---|---|
| `src/cti_workbench/main.py` | Web-Server, API, Anmeldung, Abruf-Schleife |
| `fetcher.py` | Feeds, KEV, EPSS, Volltext-Abruf (mit Schutz vor internen Adressen) |
| `matching.py` | Keyword-Listen, Punkte, Duplikate |
| `entities.py` | Akteure, Malware, Ransomware-Gruppen und Produkte mit Alias-Namen |
| `trends.py` | Trend-Zählung und Profilseiten |
| `ransomware.py` | Opfer von ransomware.live |
| `watches.py` | Watches: Suchsprache, Prüfung nach jedem Abruf, Alarm-Eingang |
| `ioc.py` | Indikatoren aus Text und HTML |
| `remote.py`, `backup.py`, `settings.py`, `db.py` | Gerätezugang, Backups, Einstellungen, Datenbank |
| `static/` | Oberfläche: `app.js` (News, Admin), `trends.js`, `watches.js`, `tools.js` (Lookup-Dienste), `style.css` |
| `Dockerfile`, `compose.yaml`, `deploy/` | Homelab-Betrieb |
| `tests/` | Tests |

```bash
uv run pytest
```

Die Bilder in `docs/screenshots/` zeigen echte öffentliche Meldungen aus den Feeds. Die Watches darin sind Beispiele.
