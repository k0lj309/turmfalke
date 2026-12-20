"""Why a watch alert fired, and the facts that matter, for the inbox and the editor's test."""
import json
import re
from typing import Any

from .db import Database
from .matching import term_to_regex

SNIPPET = 220
_URLS = re.compile(r"\bhttps?://\S+|\bwww\.\S+", re.I)
_TAGS = re.compile(r"<[^>]+>")


def _snippet(text: str, rxs: list[re.Pattern], size: int = SNIPPET, extra=None) -> list[dict]:
    """About `size` characters around the first hit, as [{"t": text, "m": is_hit}] (no HTML)."""
    text = re.sub(r"\s+", " ", _URLS.sub(" ", _TAGS.sub(" ", text or ""))).strip()
    if not text:
        return []
    spans = {m.span() for rx in rxs for m in rx.finditer(text) if m.end() > m.start()}
    if extra:
        spans.update(extra(text))
    hits = sorted(spans)
    start = 0
    if hits and hits[0][0] > 60:  # start shortly before the hit, so it is visible even on a phone
        start = text.rfind(" ", 0, hits[0][0] - 50) + 1
    end = min(len(text), start + size)
    if end < len(text):
        end = text.rfind(" ", start, end) if text.rfind(" ", start, end) > start else end
    out, pos = [], start
    if start > 0:
        out.append({"t": "…", "m": False})
    for a, b in hits:
        if a < pos or b > end:
            continue
        if a > pos:
            out.append({"t": text[pos:a], "m": False})
        out.append({"t": text[a:b], "m": True})
        pos = b
    if pos < end:
        out.append({"t": text[pos:end], "m": False})
    if end < len(text):
        out.append({"t": " …", "m": False})
    return out


def details(db: Database, alerts: list[dict], *_, spec_for: dict | None = None) -> None:
    """Add `info` to each alert. Read-only; computed when the inbox is shown.
    spec_for: {watch_id: (kind, spec)} for a watch that isn't saved yet (the editor's test)."""
    if not alerts:
        return
    specs = spec_for or {w["id"]: (w["kind"], json.loads(w["spec"])) for w in db.query("SELECT id, kind, spec FROM watches")}
    group_entity = {g.lower(): e for e in db.catalog.active for g in e.rl_groups}
    for a in alerts:
        spec = specs.get(a["watch_id"], ("", {}))[1]
        ref = a["ref"]
        info: dict[str, Any] = {}
        if ref.startswith("rv:"):
            v = db.one("SELECT * FROM ransom_victims WHERE id = ?", (ref[3:],))
            if v:
                e = group_entity.get(v["grp"].lower())
                conditions = [v[field] for key, field in (("groups", "grp"), ("sectors", "sector"), ("countries", "country")) if spec.get(key)]
                if spec.get("q"):
                    conditions.append(spec["q"])
                info = {"type": "victim", "conditions": conditions, "location": "Leak site", "victim": v["victim"], "domain": v["domain"],
                        "country": v["country"], "sector": v["sector"], "group": v["grp"], "group_entity": e.id if e else None,
                        "group_name": e.name if e else v["grp"], "discovered": v["discovered"], "snippet": _snippet(v["description"], [])}
        elif ref.startswith("kev:"):
            k = db.one("SELECT * FROM kev WHERE cve = ?", (ref[4:],))
            if k:
                ep = db.one("SELECT score, percentile FROM epss WHERE cve = ?", (k["cve"],))
                hay = " ".join(k[key] or "" for key in ("vendor", "product", "name"))
                conditions = [term for term in spec.get("terms", []) if term.upper() == k["cve"]
                              or re.search(term_to_regex(term) or re.escape(term), hay, re.I)]
                info = {"type": "kev", "conditions": conditions, "location": "CISA KEV", "cve": k["cve"], "vendor": k["vendor"],
                        "product": k["product"], "name": k["name"], "added": k["date_added"], "due": k["due_date"],
                        "ransomware": (k["ransomware"] or "").lower() == "known", "epss": dict(ep) if ep else None}
        a["info"] = info
