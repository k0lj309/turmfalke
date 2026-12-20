"""Entity editing: aliases and matching rules, opened from an entity's profile."""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Body, HTTPException

from . import catalog, trends


def router(db):
    app = APIRouter()

    @app.post("/api/catalog/preview")
    def preview_catalog(body: dict = Body(...)):
        eid = body.get("id") or catalog.new_id()
        current = db.catalog
        try:
            draft = catalog.Catalog(current.changes | {eid: current.records.get(eid, {}) | body})
        except (TypeError, ValueError) as exc:
            raise HTTPException(400, str(exc)) from None
        articles = trends._articles(db, datetime.now(timezone.utc) - timedelta(days=30), include_content=False)
        matches, examples = [], []
        for a in articles:
            text = a["title"] + "\n" + a["summary"]
            hit = next((match for key, match in draft.matcher.matches(text, a["source"]) if key == eid), None)
            if hit:
                matches.append(a["title"])
                if len(examples) < 5:
                    examples.append([a["source"], text[max(0, hit.start()-65):hit.start()], hit.group(), text[hit.end():hit.end()+85]])
        return {"count": len(matches), "titles": matches[:5], "examples": examples}

    @app.get("/api/catalog/conflicts")
    def conflicts():
        return db.catalog.conflicts

    @app.post("/api/catalog/resolve")
    def resolve(body: dict):
        with db.catalog_transaction() as (c, pending):
            changes = db.catalog.changes.copy()
            discard = [eid for eid in body.get("discard", []) if eid in db.catalog.conflicts]
            for eid in discard:
                changes.pop(eid, None)
            try:
                pending["catalog"] = catalog.save(c, changes, resolve=True, current=db.catalog, drop=discard)
            except ValueError as exc:
                raise HTTPException(400, str(exc))
        return {"ok": True}

    @app.get("/api/catalog")
    def list_catalog():
        snapshot = db.catalog
        return [r | {"modified": eid in snapshot.changes or eid in snapshot.held} for eid, r in snapshot.records.items()]

    @app.post("/api/catalog")
    def edit_catalog(body: dict = Body(...)):
        eid = body.get("id") or catalog.new_id()
        try:
            with db.catalog_transaction() as (c, pending):
                current = db.catalog
                if body.get("id") and eid not in current.records:
                    raise HTTPException(404, "Unknown entity")
                changes = current.changes.copy()
                if body.get("reset"):
                    if eid.startswith("local-"):
                        raise ValueError("Disable custom entities instead")
                    changes.pop(eid, None)
                else:
                    changes[eid] = current.records.get(eid, {}) | body
                updated = catalog.save(c, changes, current=current, drop=[eid] if body.get("reset") else ())
                pending["catalog"] = updated
            return updated.records[eid]
        except (ValueError, TypeError) as exc:
            raise HTTPException(400, str(exc)) from None

    return app
