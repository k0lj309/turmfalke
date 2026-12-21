import { h, $, api, ago, toast } from "./util.js";

export function initAdmin({renderData, loadAdmin, loadArticles}) {
  async function renderBackups() {
    const b = await api("/api/backups");
    $("#backup-info").textContent = (b.auto
      ? `Once a day while the app runs, the database and configuration are copied to ${b.folder || "?"} — the last ${b.keep} days are kept.`
      : `Off: nothing is copied automatically. “Back up now” still works, and the backups below stay in ${b.folder || "?"} until you delete them.`)
      + ` Last backup: ${b.last ? ago(b.last) : "never"}.`;
    $("#backup-list").replaceChildren(...(b.items.length ? b.items.slice(0, 14).map((x) => h("div", { class: "custom-row" },
      h("span", { class: "cn" }, x.day), h("span", { class: "cu" }, x.db), h("span", { class: "muted small" }, `${(x.bytes / 1048576).toFixed(1)} MB`), h("button",{class:"btn small",onclick:async()=>{
        const check=await api("/api/backups/verify",{method:"POST",body:{db:x.db}});
        toast(check.ok?"Integrity OK":"Integrity check failed"); renderData();
      }},"Verify"), x.config ? h("span", { class: "muted small" }, "+ config")  : null))
      : [h("p", { class: "muted small" }, "No backups yet.")]),
    h("p", { class: "muted small" }, "To restore: quit the app, copy a workbench-DATE.db over data/workbench.db, start the app again."));
  }
  $("#backup-now").addEventListener("click", async (e) => {
    e.target.disabled = true;
    try { const r = await api("/api/backups", { method: "POST" }); toast(`Backup saved (${(r.bytes / 1048576).toFixed(1)} MB)`); renderBackups(); }
    catch (err) { toast(err.message); }
    finally { e.target.disabled = false; }
  });

  $("#import-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    e.target.value = "";
    if (!file) return;
    try {
      const data = JSON.parse(await file.text());
      data.replace_keyword_lists = $("#import-replace").checked;
      const p = await api("/api/admin/import/preview",{method:"POST",body:data});
      const summary = `Add ${p.added_feeds} feeds, ${p.added_watches} watches and ${p.added_lists} lists. Update ${p.updated_lists} lists and remove ${p.removed_lists}. Skip ${p.skipped_feeds} duplicate feeds and ${p.skipped_watch_count} duplicate watches. Add ${p.added_entities} entities and ${p.added_collections} collections. Update ${p.updated_entities} entities. Changed settings — ${p.changed_settings.join(", ") || "none"}.`;
      $("#import-result").textContent = summary;
      if (!confirm(summary+" Apply configuration?")) return;
      const r = await api("/api/admin/import", { method: "POST", body: data });
      $("#import-result").textContent = [
        `Imported ${r.added_feeds} feeds and ${r.added_watches} watches. Added ${r.added_lists} lists and updated ${r.updated_lists}.`,
        `Skipped ${r.skipped_feeds} existing feeds and ${r.skipped_watch_count} watches.`,
        ...r.skipped_watches.map(w => `${w.name} (${w.kind}) — ${w.reason}`),
      ].join("\n");
      await loadAdmin();
      loadArticles();
    } catch (err) { $("#import-result").textContent = `Import failed. ${err.message}`; }
  });

  return renderBackups;
}
