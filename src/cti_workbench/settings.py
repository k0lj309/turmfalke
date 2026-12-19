"""User-adjustable settings, stored as one JSON blob in the meta table."""

from __future__ import annotations

import json
import re
from typing import Any

from .db import Database

LOOKUP_TYPES = ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "cve", "attack", "asn", "email"]

DEFAULTS: dict[str, Any] = {
    # fetching & storage
    "refresh_minutes": 20,
    "retention_days": 60,
    # reading
    "start_view": "all",          # all | high | matched | kev | starred
    "start_days": "3",            # 1 | 3 | 7 | 30
    "start_sort": "priority",     # priority | newest
    "start_unread": False,
    "mark_read_on_open": True,
    "group_duplicates": True,
    "group_threshold": 0.5,       # 0.3 (aggressive) .. 0.8 (strict)
    "group_window_hours": 72,
    "theme": "auto",              # auto | dark | light
    # alerts & digest
    "alert_min_priority": 3,      # 3 = High only, 2 = High + Medium
    "alert_on_kev": True,
    "digest_days": 1,
    "digest_min_priority": 2,
    # phone access over Tailscale
    "remote_access": False,
    # ransomware tracker
    "ransom_countries": ["DE", "AT", "CH"],
    # IOC extraction from articles
    "strict_article_domains": True,
    # lookups & tools
    "disabled_lookups": [],       # service names hidden everywhere, e.g. ["Spur"]
    "custom_lookups": [],         # [{"name", "url", "types": [...]}]
    "custom_tools": [],           # [{"n", "u", "d", "c"}]
}


def _clamp(v: Any, lo: float, hi: float, cast=int):
    return max(lo, min(hi, cast(v)))


def _choice(v: Any, options: list) -> Any:
    if v not in options:
        raise ValueError(f"must be one of {options}")
    return v


def _url(v: Any) -> str:
    v = str(v).strip()
    if not re.match(r"^https?://", v, re.IGNORECASE):
        raise ValueError("URL must start with http:// or https://")
    return v[:2000]


def _custom_lookups(v: Any) -> list[dict]:
    out = []
    for item in list(v or [])[:100]:
        types = [t for t in item.get("types", []) if t in LOOKUP_TYPES]
        name = str(item.get("name", "")).strip()[:40]
        if not name or not types:
            raise ValueError("each custom lookup needs a name and at least one indicator type")
        url = _url(item.get("url", ""))
        if "{v}" not in url and "{e}" not in url:
            raise ValueError(f"lookup URL for {name} must contain {{v}} or {{e}}")
        out.append({"name": name, "url": url, "types": types})
    return out


def _custom_tools(v: Any) -> list[dict]:
    out = []
    for item in list(v or [])[:200]:
        name = str(item.get("n", "")).strip()[:60]
        if not name:
            raise ValueError("each custom tool needs a name")
        out.append({
            "n": name,
            "u": _url(item.get("u", "")),
            "d": str(item.get("d", "")).strip()[:300],
            "c": str(item.get("c", "") or "My tools").strip()[:40],
        })
    return out


VALIDATORS = {
    "refresh_minutes": lambda v: _clamp(v, 5, 720),
    "retention_days": lambda v: _clamp(v, 7, 730),
    "start_view": lambda v: _choice(v, ["all", "high", "matched", "kev", "starred"]),
    "start_days": lambda v: _choice(str(v), ["1", "3", "7", "30"]),
    "start_sort": lambda v: _choice(v, ["priority", "newest"]),
    "start_unread": bool,
    "mark_read_on_open": bool,
    "group_duplicates": bool,
    "group_threshold": lambda v: round(_clamp(v, 0.2, 0.9, float), 2),
    "group_window_hours": lambda v: _clamp(v, 6, 336),
    "theme": lambda v: _choice(v, ["auto", "dark", "light"]),
    "alert_min_priority": lambda v: _choice(int(v), [2, 3]),
    "alert_on_kev": bool,
    "digest_days": lambda v: _clamp(v, 1, 30),
    "digest_min_priority": lambda v: _choice(int(v), [1, 2, 3]),
    "strict_article_domains": bool,
    "remote_access": bool,
    "ransom_countries": lambda v: sorted({str(c).strip().upper()[:2] for c in list(v or [])[:60] if re.fullmatch(r"[A-Za-z]{2}", str(c).strip())}),
    "disabled_lookups": lambda v: sorted({str(x)[:40] for x in list(v or [])[:200]}),
    "custom_lookups": _custom_lookups,
    "custom_tools": _custom_tools,
}


def get_settings(db: Database) -> dict[str, Any]:
    raw = db.get_meta("settings")
    stored = json.loads(raw) if raw else {}
    return {k: stored.get(k, d) for k, d in DEFAULTS.items()}


def update_settings(db: Database, patch: dict[str, Any]) -> dict[str, Any]:
    """Validate and merge; raises ValueError with a readable message."""
    current = get_settings(db)
    for key, value in patch.items():
        if key not in VALIDATORS:
            raise ValueError(f"unknown setting: {key}")
        try:
            current[key] = VALIDATORS[key](value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{key}: {exc}") from None
    db.set_meta("settings", json.dumps(current))
    return current
