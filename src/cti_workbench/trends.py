"""Trending entities (this period vs the previous one) and entity pages."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from . import ransomware
from .db import Database
from .entities import TYPE_LABELS
from .catalog import DEFAULT
from .settings import get_settings
from .ioc import extract

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
PER_SOURCE_CAP = 3  # one chatty source (e.g. CERT advisories) can't dominate a trend
SKIP_CATEGORIES = ("Ransomware",)  # leak-site victim posts: covered by the victim tracker


class EntityIndex:
    """Caches which entities each article mentions (title + summary)."""

    def __init__(self, db=None) -> None:
        self.db = db
        self._cache: dict[str, frozenset[str]] = {}

    def of(self, art: dict) -> frozenset[str]:
        catalog = self.db.catalog if self.db else DEFAULT
        cache = catalog.cache if self.db else self._cache
        hit = cache.get(art["id"])
        if hit is None:
            hit = frozenset(catalog.matcher.find(f"{art['title']}\n{art['summary']}", art.get("source", "")))
            if len(cache) > 50_000:
                cache.clear()
            cache[art["id"]] = hit
        return hit


def _articles(db: Database, since: datetime, *, include_content=True) -> list[dict]:
    content = "a.content," if include_content else ""
    rows = db.query(
        f"SELECT a.id, a.title, a.summary, a.published, a.link, a.read, a.starred, {content} "
        "f.name AS source, f.category FROM articles a JOIN feeds f ON f.id = a.feed_id "
        f"WHERE f.enabled = 1 AND a.published >= ? AND f.category NOT IN ({','.join('?' * len(SKIP_CATEGORIES))}) "
        "ORDER BY a.published DESC",
        (since.isoformat(), *SKIP_CATEGORIES),
    )
    return [dict(r) for r in rows]


def _is_spiking(cur: int, prev: int) -> bool:
    return cur >= 3 and (prev == 0 or cur >= 2 * prev + 1)


def trends(db: Database, index: EntityIndex, kev: set[str], days: int = 7, top: int = 12, collection: str = "") -> dict:
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=days)
    prev_start = start - timedelta(days=days)
    # one value per calendar day of the period (the first day is partial), so every counted story shows up
    spark_days = days + 1
    spark_start = start.date()
    arts = _articles(db, min(prev_start, datetime.combine(spark_start, datetime.min.time(), timezone.utc)), include_content=False)

    # (key, source) -> articles, per period; capped per source when summed
    cur_src: Counter = Counter()
    prev_src: Counter = Counter()
    spark_src: Counter = Counter()  # (key, day, source)
    cve_products: dict[str, Counter] = defaultdict(Counter)  # CVE -> vendors/products named alongside it
    article_count = 0
    for a in arts:
        ts = datetime.fromisoformat(a["published"])
        keys = set(index.of(a)) | {c.upper() for c in CVE_RE.findall(f"{a['title']}\n{a['summary']}")}
        if collection:
            keys.intersection_update(db.catalog.collections.get(collection, set()))
        if ts >= start and (keys or not collection):
            article_count += 1
        day = ts.date().isoformat()
        for k in keys:
            spark_src[(k, day, a["source"])] += 1
            if ts >= start:
                cur_src[(k, a["source"])] += 1
                if k.startswith("CVE-"):
                    for p in keys:
                        if not p.startswith("CVE-") and db.catalog.by_id[p].type == "product":
                            cve_products[k][p] += 1
            elif ts >= prev_start:
                prev_src[(k, a["source"])] += 1

    def capped(src_counts: Counter) -> Counter:
        out: Counter = Counter()
        for (k, _src), n in src_counts.items():
            out[k] += min(n, PER_SOURCE_CAP)
        return out

    cur, prev = capped(cur_src), capped(prev_src)
    spark: dict[str, Counter] = defaultdict(Counter)
    for (k, day, _src), n in spark_src.items():
        spark[k][day] += min(n, 1)  # per day: how many sources mentioned it
    is_cve = lambda k: k.startswith("CVE-")  # noqa: E731
    cve_cur = Counter({k: n for k, n in cur.items() if is_cve(k)})
    cve_prev = Counter({k: n for k, n in prev.items() if is_cve(k)})
    cur = Counter({k: n for k, n in cur.items() if not is_cve(k)})
    prev = Counter({k: n for k, n in prev.items() if not is_cve(k)})

    # Feeds only hand out their latest items and pruning drops old ones, so "the period
    # before" is only meaningful once stories are complete for two full periods.
    first_fetch = db.get_meta("history_from") or db.one(
        "SELECT MIN(fetched) AS t FROM articles a JOIN feeds f ON f.id=a.feed_id WHERE f.enabled AND NOT a.starred AND a.note=''")["t"]
    needs_retention = 2 * days if 2 * days > get_settings(db)["retention_days"] else None
    comparable_from = (datetime.fromisoformat(first_fetch) + timedelta(days=2 * days)) if first_fetch else now
    comparable = bool(first_fetch) and not needs_retention and comparable_from <= now

    day_keys = [(spark_start + timedelta(days=i)).isoformat() for i in range(spark_days)]

    def row(key: str, name: str, typ: str, c: int, p: int, extra: dict | None = None) -> dict:
        return {
            "sources": sorted(src for k, src in cur_src if k == key),
            "id": key, "name": name, "type": typ, "count": c, "prev": p if comparable else None,
            "spiking": comparable and _is_spiking(c, p), "new": comparable and p == 0 and c >= 2,
            "spark": [spark[key].get(d, 0) for d in day_keys], **(extra or {}),
        }

    groups: dict[str, list[dict]] = {t: [] for t in TYPE_LABELS}
    for eid, c in cur.most_common():
        e = db.catalog.by_id[eid]
        if len(groups[e.type]) < top:
            groups[e.type].append(row(eid, e.name, e.type, c, prev.get(eid, 0), {"origin": e.origin}))
    top_cves = [c for c, _ in cve_cur.most_common(top)]
    kev_rows = {r["cve"]: r for r in db.query(
        f"SELECT cve, vendor, product, name FROM kev WHERE cve IN ({','.join('?' * len(top_cves))})", top_cves)} if top_cves else {}

    def cve_label(c: str) -> dict:
        """What the CVE is about: KEV's vendor + product, else the product the stories name most."""
        k = kev_rows.get(c)
        if k and (k["vendor"] or k["product"]):
            vendor, product = (k["vendor"] or "").strip(), (k["product"] or "").strip()
            label = product if vendor and product.lower().startswith(vendor.lower()) else " ".join(x for x in (vendor, product) if x)
            return {"label": label, "label_from": "kev", "kev_name": k["name"]}
        if cve_products.get(c):
            return {"label": db.catalog.by_id[cve_products[c].most_common(1)[0][0]].name, "label_from": "news"}
        return {"label": "", "label_from": ""}

    cves = [row(c, c, "cve", cve_cur[c], cve_prev.get(c, 0), {"kev": c in kev, **cve_label(c)}) for c in top_cves]
    movers = sorted(
        (r for g in groups.values() for r in g if r["spiking"]),
        key=lambda r: (r["count"] - (r["prev"] or 0), r["count"]), reverse=True,
    )[:8]
    return {
        "history_start": first_fetch, "collections": sorted(db.catalog.collections),
        "days": days, "spark_days": day_keys,
        "groups": [{"type": t, "label": TYPE_LABELS[t], "items": groups[t]} for t in TYPE_LABELS],
        "cves": cves, "movers": movers, "articles": article_count,
        "comparable": comparable, "comparable_from": comparable_from.date().isoformat(), "needs_retention": needs_retention, "per_source_cap": PER_SOURCE_CAP,
    }


def entity_page(db: Database, index: EntityIndex, eid: str, days: int = 30) -> dict | None:
    e = db.catalog.by_id.get(eid)
    if not e:
        return None
    now = datetime.now(timezone.utc)
    arts = [a for a in _articles(db, now - timedelta(days=days)) if eid in index.of(a)]

    daily = Counter(datetime.fromisoformat(a["published"]).date().isoformat() for a in arts)
    first = (now - timedelta(days=days - 1)).date()
    timeline = [{"date": (first + timedelta(days=i)).isoformat(), "count": daily.get((first + timedelta(days=i)).isoformat(), 0)} for i in range(days)]

    co: Counter = Counter()
    for a in arts:
        co.update(x for x in index.of(a) if x != eid)

    techniques: Counter = Counter()
    iocs: dict[str, Counter] = defaultdict(Counter)
    scanned = 0
    for a in arts:
        if not a["content"]:
            continue
        scanned += 1
        found = extract(a["content"], strict=True)
        techniques.update(found.pop("attack", []))
        found.pop("cve", None)
        for k, vals in found.items():
            iocs[k].update(vals)

    links = []
    if e.mitre:
        links.append(["MITRE ATT&CK", f"https://attack.mitre.org/groups/{e.mitre}/"])
    links.append(["Web search", f"https://duckduckgo.com/?q={e.name.replace(' ', '+')}+{'ransomware' if e.type == 'ransomware' else 'threat'}"])
    if e.type == "ransomware":
        links.append(["ransomware.live", "https://www.ransomware.live/"])

    return {
        "entity": {"id": e.id, "name": e.name, "type": e.type, "type_label": TYPE_LABELS[e.type],
                   "aliases": e.aliases, "origin": e.origin, "mitre": e.mitre, "links": links},
        "days": days,
        "total": len(arts),
        "timeline": timeline,
        "articles": [{k: a[k] for k in ("id", "title", "link", "source", "category", "published")} | {"read": bool(a["read"]), "has_text": bool(a["content"])} for a in arts[:150]],
        "co_mentions": [{"id": x, "name": db.catalog.by_id[x].name, "type": db.catalog.by_id[x].type, "count": n} for x, n in co.most_common(12)],
        "techniques": [{"id": t, "count": n} for t, n in techniques.most_common(40)],
        "iocs": {k: [v for v, _ in c.most_common(200)] for k, c in iocs.items()},
        "reports_scanned": scanned,
        "reports_unscanned": sum(1 for a in arts if not a["content"]),
        "victims": ransomware.for_groups(db, e.rl_groups) if e.type == "ransomware" else None,
    }


def collect_candidates(db: Database, index: EntityIndex, eid: str, days: int = 30, limit: int = 8) -> list[dict]:
    """Articles about this entity whose full text isn't cached yet; reports first."""
    now = datetime.now(timezone.utc)
    arts = [a for a in _articles(db, now - timedelta(days=days)) if eid in index.of(a) and not a["content"]]
    rank = {"Research": 0, "Gov/CERT": 1}
    arts.sort(key=lambda a: a["published"], reverse=True)
    arts.sort(key=lambda a: rank.get(a["category"], 2))  # stable: newest first within each rank
    return arts[:limit]
