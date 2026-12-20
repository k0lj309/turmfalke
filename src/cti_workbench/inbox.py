"""Alert paging, filtering and read state."""
import json
from datetime import timedelta

from fastapi import Body, HTTPException

from .explanations import details
from .watches import _iso, _now, unread


def register(r, db, entity_index):
    @r.get("/api/alerts")
    def list_alerts(watch: int | None = None, unread_only: bool = False, limit: int = 100, cursor: str | None = None, sort: str = "newest", kind: str = "", start: str = "", end: str = "", recent: bool = False):
        where, params = ["w.enabled = 1"], []
        if watch:
            where, params = ["a.watch_id = ?"], [watch]
        if unread_only:
            where.append("a.read = 0")
        if kind:
            where.append("w.kind=?")
            params.append(kind)
        if start:
            where.append("a.created>=?")
            params.append(start)
        if end:
            where.append("a.created<=?")
            params.append(end+"T23:59:59.999999Z")
        briefing = None
        if recent:
            where.append("a.created >= ?")
            params.append(_iso(_now() - timedelta(hours=24)))
            if cursor is None:
                # A single item may have triggered several watches.
                counts = db.query(
                    "SELECT CASE WHEN a.ref LIKE 'kev:%' THEN 'kev' "
                    "WHEN a.ref LIKE 'rv:%' THEN 'ransom' ELSE 'news' END AS category, "
                    "COUNT(DISTINCT a.ref) AS n FROM alerts a JOIN watches w ON w.id=a.watch_id "
                    f"WHERE {' AND '.join(where)} GROUP BY category", params)
                briefing = {row["category"]: row["n"] for row in counts}
        order = {"oldest": "a.created, a.happened, a.id", "watch": "w.name COLLATE NOCASE, a.id"}.get(
            sort, "a.created DESC, a.happened DESC, a.id DESC")
        # Carry the actual sort keys so deleting the last row cannot strand the next page.
        by_name = sort == "watch"
        if cursor is not None:
            try:
                keys = json.loads(cursor)
                if (not isinstance(keys, list) or len(keys) != (2 if by_name else 3)
                        or not all(isinstance(k, str) for k in keys[:-1])
                        or type(keys[-1]) is not int or not 0 < keys[-1] < 2**63):
                    raise ValueError
            except ValueError:
                raise HTTPException(400, "Invalid alert cursor") from None
            if by_name:
                where.append("(w.name COLLATE NOCASE,a.id) > (?,?)")
            else:
                comparison = ">" if sort == "oldest" else "<"
                where.append(f"(a.created,a.happened,a.id) {comparison} (?,?,?)")
            params.extend(keys)
        limit = max(1, min(limit, 100))
        rows = db.query(
            "SELECT a.*, w.name AS watch, w.kind, (SELECT 1 FROM articles x WHERE x.id = a.ref) AS article "
            f"FROM alerts a JOIN watches w ON w.id = a.watch_id WHERE {' AND '.join(where)} "
            f"ORDER BY {order} LIMIT ?", (*params, limit + 1))
        next_cursor = None
        if len(rows) > limit:
            rows.pop()
            fields = ("watch", "id") if by_name else ("created", "happened", "id")
            next_cursor = json.dumps([rows[-1][k] for k in fields])
        items = [dict(x) | {"read": bool(x["read"]), "article": bool(x["article"])} for x in rows]
        details(db, items, entity_index)
        return {"briefing": briefing, "items": items, "next_cursor": next_cursor, "unread": unread(db)}

    @r.post("/api/alerts/read")
    def mark_read(body: dict = Body(...)):
        read = int(bool(body.get("read", True)))
        with db.tx() as c:
            if body.get("ids"):
                ids = [int(i) for i in body["ids"]][:1000]
                c.execute(f"UPDATE alerts SET read = ? WHERE id IN ({','.join('?' * len(ids))})", (read, *ids))
            elif body.get("watch"):
                c.execute("UPDATE alerts SET read = ? WHERE watch_id = ?", (read, int(body["watch"])))
            elif body.get("all"):
                c.execute("UPDATE alerts SET read = ? WHERE watch_id IN (SELECT id FROM watches WHERE enabled=1)", (read,))
        return {"unread": unread(db)}

