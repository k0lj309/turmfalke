// Watches tab: alerts for new ransomware leak-site victims and CISA KEV additions (left: the
// watches, right: the inbox), plus the watch editor. News is covered by keyword lists.
import { h, $, api, ago, toast, icon, modal, closeModal, safeUrl } from "./util.js";
import { countryName } from "./trends.js";

const KINDS = [
  ["ransom", "Ransomware victims", "globe"],
  ["kev", "CISA KEV", "shield"],
];
const KIND = Object.fromEntries(KINDS.map(([k, label, ic]) => [k, { label, ic }]));

const list = (v) => (Array.isArray(v) ? v : String(v || "").split(/[,\n]/)).map((x) => x.trim()).filter(Boolean);

export function initWatches({ openArticle, openLookup, openEntity, settings, onUnread }) {
  const st = { watches: [], sel: null, unreadOnly: false };

  function describe(w) {
    const s = w.spec;
    if (w.kind === "ransom") return [s.countries?.join(", "), s.sectors?.join(", "), s.groups?.join(", "), s.q && `“${s.q}”`].filter(Boolean).join(" · ");
    return s.terms.join(", ");
  }

  // ----- tab -----
  async function show() {
    const r = await api("/api/watches");
    st.watches = r.watches;
    if (st.sel && !st.watches.some((w) => w.id === st.sel)) st.sel = null;
    onUnread(r.unread);
    renderSide();
    await renderInbox();
  }

  function renderSide() {
    const row = (id, label, glyph, unread, total, w) =>
      h("li", { class: st.sel === id ? "active" : "", onclick: () => { st.sel = id; renderSide(); renderInbox(); } },
        h("span", { class: "icon" }, icon(glyph)),
        h("span", { class: "w-label" }, h("span", { class: "label" }, label),
          w && (!w.enabled || !w.name.toLowerCase().includes(describe(w).toLowerCase()))
            ? h("span", { class: "w-desc" }, w.enabled ? describe(w) : "Paused") : null),
        h("span", { class: "count", title: `${unread} unread of ${total}` }, unread ? h("b", {}, unread) : String(total || "")));
    const totalUnread = st.watches.filter((w) => w.enabled).reduce((n, w) => n + w.unread, 0);
    const totalAll = st.watches.filter((w) => w.enabled).reduce((n, w) => n + w.total, 0);
    $("#w-side").replaceChildren(...[
      h("div", { class: "w-side-head" }, h("div", { class: "side-title" }, "Watches"), h("span", { class: "spacer" }),
        h("button", { class: "btn small primary", onclick: () => open() }, "+ New watch")),
      h("ul", { class: "side-list w-list" },
        row(null, "All alerts", "inbox", totalUnread, totalAll),
        ...st.watches.map((w) => {
          const li = row(w.id, w.name, KIND[w.kind].ic, w.unread, w.total, w);
          if (!w.enabled) li.classList.add("paused");
          return li;
        })),
      h("details", { class: "w-intro", open: !st.watches.length },
        h("summary", {}, "Watch templates"),
        h("p", {}, "Watches alert on new ransomware leak-site victims and new CISA KEV entries. For news, use keyword lists. Choose an example, adjust it and test it before saving."),
        h("div", { class: "w-templates" },
          ...[
            ["Exploited vulnerabilities", "kev", { terms: ["Microsoft", "Fortinet", "Ivanti"] }],
            ["Regional ransomware", "ransom", { countries: settings()?.ransom_countries || ["DE", "AT", "CH"] }],
            ["Supplier on a leak site", "ransom", { q: "acme" }],
          ].map(([name, kind, spec]) => h("button", { class: "btn small",
            onclick: () => open(null, { name, kind, spec }) }, name)))),
    ].filter(Boolean));
  }

  let inboxVersion = 0;
  async function renderInbox() {
    const version = ++inboxVersion;
    const w = st.watches.find((x) => x.id === st.sel);
    const q = new URLSearchParams({ unread_only: st.unreadOnly });
    if (st.sel) q.set("watch", st.sel);
    for (const k of ["kind","sort","start","end"]) if (st[k]) q.set(k,st[k]);
    if (st.recent) q.set("recent", "true");
    const filtered = st.recent || st.kind || st.start || st.end || st.unreadOnly;
    const reset = () => {
      Object.assign(st, { recent: false, kind: "", start: "", end: "", unreadOnly: false });
      renderInbox();
    };
    const filter = (k,label,options) => {
      const attrs = {class:"btn small", "aria-label":label, title:label, onchange:e=>{if (!options) st.recent = false; st[k]=e.target.value; renderInbox();}};
      return options ? h("select",attrs,...options.map(([value,text])=>h("option",{value,selected:st[k]===value},text)))
        : h("input",{...attrs,type:"date",value:st[k]||""});
    };
    const muted = w && Date.parse(w.muted_until)>Date.now();
    const mute = hours=>h("button",{class:"btn small",onclick:async()=>{
      await api("/api/watches/"+w.id,{method:"PATCH",body:{mute_hours:hours}}); show();
    }},hours===24?"Mute 24h":hours?"Mute 7d":"Unmute");
    const r = await api(`/api/alerts?${q}`);
    if (version !== inboxVersion) return;
    onUnread(r.unread);
    const seg = h("div", { class: "seg" }, ...[[false, "All"], [true, "Unread"]].map(([v, t]) =>
      h("button", { class: st.unreadOnly === v ? "active" : "", onclick: () => { st.unreadOnly = v; renderInbox(); } }, t)));
    const markAll = h("button", { class: "btn small ghost", onclick: async () => {
      await api("/api/alerts/read", { method: "POST", body: st.sel ? { watch: st.sel } : { all: true } });
      show();
    } }, icon("check-all"), "Mark all read");
    const more = h("button", {class:"btn small", onclick: async () => {
      more.disabled = true;
      try {
        q.set("cursor", r.next_cursor);
        const page = await api("/api/alerts?" + q);
        if (!more.isConnected) return;
        more.previousElementSibling.append(...page.items.map(a => alertRow(a, !st.sel)));
        r.next_cursor = page.next_cursor;
        if (!r.next_cursor) more.remove();
      } finally { more.disabled = false; }
    }}, "Load more");
    $("#w-inbox").replaceChildren(...[
      h("div", { class: "w-head" },
        h("div", {}, h("h1", {}, w ? w.name : "All alerts"),
          w ? h("div", { class: "muted small" }, `${KIND[w.kind].label} · ${describe(w)}${w.enabled ? "" : " · paused"}`) : null),
        h("span", { class: "spacer" }), seg, filtered ? h("button", { class: "btn small", onclick: reset }, "Clear filters") : markAll,
        w ? h("button", { class: "btn small", onclick: () => open(w) }, icon("pencil"), "Edit") : null),
      w ? h("div",{class:"w-head muted small"}, "Checked "+ago(w.checked)+" · Last match "+(w.last_match?ago(w.last_match):"never"),
        h("button",{class:"btn small",onclick:()=>open(null,{...w,name:w.name+" copy"})},"Duplicate watch"),
        muted ? mute(0) : [mute(24),mute(168)]) : null,
      h("div",{class:"w-head"},
        h("button", { class: "btn small" + (st.recent ? " primary" : ""), "aria-pressed": String(!!st.recent),
          onclick: () => { st.start = st.end = ""; st.recent = !st.recent; renderInbox(); } }, "Last 24 hours"),
        filter("sort","Sort",[["newest","Newest"],["oldest","Oldest"],["watch","Watch name"]]),
        filter("kind","Watch type",[["","All types"],...KINDS]),"From",filter("start","From"),"To",filter("end","To")),
      r.briefing ? h("section", { class: "w-brief" },
        h("strong", {}, "Last 24 hours · unique items"),
        h("div", { class: "w-counts" }, ...[["kev", "KEV additions"], ["ransom", "Ransomware claims"]]
          .map(([key, label]) => h("span", {}, h("b", {}, String(r.briefing[key] || 0)), " ", label))),
        h("div", { class: "muted small" }, "Based on inbox arrival, including backfills. Each matching watch appears below.")) : null,
      r.items.length
        ? h("ul", { class: "w-alerts" }, ...r.items.map((a) => alertRow(a, !st.sel)))
        : filtered ? h("div", { class: "empty-state" }, "No alerts match these filters.")
        : h("div", { class: "empty-state" }, h("div", { class: "big" }, st.watches.length ? "Nothing here yet" : "No watches yet"),
            st.watches.length ? h("p", {}, "A watch alerts on what arrives after you create it, so new hits appear after the next feed refresh.") : "Choose a watch template or start with “+ New watch”.",
            st.watches.length && !st.unreadOnly ? backfillBtn(w ? [w] : st.watches.filter((x) => x.enabled)) : null),
      r.next_cursor ? more : null,
    ].filter(Boolean));
  }

  // Fill the inbox with real matches from the last week: see what a watch catches without waiting.
  function backfillBtn(list) {
    const btn = h("button", { class: "btn small", onclick: async () => {
      btn.disabled = true;
      let added = 0;
      try {
        for (const w of list) added += (await api(`/api/watches/${w.id}/backfill`, { method: "POST", body: { days: 7 } })).added;
        toast(added ? `Added ${added} match${added === 1 ? "" : "es"} from the last 7 days` : "No matches in the last 7 days either");
        show();
      } catch (e) { toast(e.message); btn.disabled = false; }
    } }, icon("refresh"), "Show matches from the last 7 days");
    return list.length ? btn : null;
  }

  // [{t, m}] -> text with the matching words marked (built as nodes, never as HTML)
  const marked = (parts) => parts.map((p) => (p.m ? h("mark", {}, p.t) : p.t));
  const fmtDay = (iso) => (iso ? new Date(iso.length === 10 ? iso + "T12:00:00" : iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "");

  // The lines under an alert: why it fired and the facts that matter, per kind of alert.
  function alertInfo(i, markRead, a) {
    const entChip = (id, name, type) => h("button", { class: `chip ent ent-${type || "actor"}`, title: "Open profile",
      onclick: () => { markRead(); openEntity(id); } }, name);
    if (i.type === "article") {
      const facts = [
        ...i.names.map((e) => entChip(e.id, e.name, e.type)),
        ...i.cves.map((c) => h("button", { class: "chip", title: "Look up", onclick: () => { markRead(); openLookup(c.id); } },
          c.id, c.kev ? h("span", { class: "tag solid-kev" }, "KEV") : null)),
      ];
      return [
        i.snippet.length ? h("p", { class: "w-why" }, i.from_full_text ? h("span", { class: "w-src" }, "In the story: ") : null, ...marked(i.snippet)) : null,
        facts.length ? h("div", { class: "w-facts" }, ...facts) : null,
      ].filter(Boolean);
    }
    if (i.type === "victim") {
      return [
        h("div", { class: "w-facts" },
          i.group_entity ? entChip(i.group_entity, i.group_name, "ransomware") : h("span", { class: "tag outline" }, i.group),
          i.country ? h("span", { class: "w-fact" }, icon("globe"), countryName(i.country)) : null,
          i.sector ? h("span", { class: "w-fact" }, i.sector) : null,
          i.domain && i.domain !== i.victim ? h("span", { class: "w-fact mono" }, i.domain) : null),
        i.snippet.length ? h("p", { class: "w-why" }, h("span", { class: "w-src" }, "The group writes: "), ...marked(i.snippet)) : null,
      ].filter(Boolean);
    }
    if (i.type === "kev") {
      const pct = i.epss ? i.epss.score * 100 : null;
      return [h("div", { class: "w-facts" },
        [i.vendor, i.product].filter(Boolean).length ? h("span", { class: "w-fact strong" }, [i.vendor, i.product].filter(Boolean).join(" · ")) : null,
        i.ransomware ? h("span", { class: "tag solid-kev", title: "CISA: known to be used in ransomware campaigns" }, "Used by ransomware") : null,
        pct !== null ? h("span", { class: "tag epss" + (i.epss.score >= 0.1 ? " hot" : ""), title: "Chance of exploitation in the next 30 days (FIRST EPSS)" },
          `EPSS ${pct < 1 ? "<1" : pct >= 99.5 ? ">99" : Math.round(pct)}%`) : null,
        i.added ? h("span", { class: "w-fact" }, `added ${fmtDay(i.added)}`) : null,
        i.due ? h("span", { class: "w-fact", title: "Deadline for US federal agencies to patch" }, `patch by ${fmtDay(i.due)}`) : null)];
    }
    return [];
  }

  function alertRow(a, showWatch) {
    const li = h("li", { class: a.read ? "read" : "" });
    const markRead = async () => {
      if (a.read) return;
      a.read = true; li.classList.add("read");
      const r = await api("/api/alerts/read", { method: "POST", body: { ids: [a.id] } });
      onUnread(r.unread);
      const w = st.watches.find((x) => x.id === a.watch_id);
      if (w) { w.unread = Math.max(0, w.unread - 1); renderSide(); }
    };
    const openIt = (ev) => {
      ev.preventDefault();
      markRead();
      if (a.article) openArticle(a.ref);
      else if (a.link) window.open(safeUrl(a.link), "_blank", "noopener,noreferrer");
    };
    const cve = a.ref.startsWith("kev:") ? a.ref.slice(4) : null;
    const info = a.info || {};
    const title = info.title_marks?.some((s) => s.m) ? marked(info.title_marks) : [a.title];
    li.append(
      h("span", { class: "w-dot", title: a.read ? "Read" : "Unread" }),
      h("div", { class: "w-main" },
        h("a", { class: "w-title", href: a.link || "#", onclick: openIt }, ...title),
        h("div", { class: "w-meta" },
          showWatch ? h("span", { class: "w-watch" }, icon(KIND[a.kind]?.ic || "bell"), a.watch) : null,
          h("span", {}, a.source), a.detail && info.type !== "victim" && info.type !== "kev" ? h("span", {}, a.detail) : null,
          h("span", { title: new Date(a.happened).toLocaleString() }, info.type === "victim" ? `posted ${ago(a.happened)}` : ago(a.happened))),
        info.conditions?.length ? h("div", {class:"muted small"}, [info.location, ...info.conditions].join(" · ")) : null,
        ...alertInfo(info, markRead, a)),
      h("div", { class: "w-actions" },
        cve ? h("button", { class: "btn small ghost", onclick: () => { markRead(); openLookup(cve); } }, "Look up") : null,
        a.read ? null : h("button", { class: "icon-btn", title: "Mark read", "aria-label": "Mark read", onclick: markRead }, icon("check"))),
    );
    return li;
  }

  // ----- editor -----
  async function open(existing = null, prefill = {}) {
    const w = existing || { name: prefill.name || "", kind: prefill.kind || "ransom", spec: prefill.spec || {}, enabled: true };
    let kind = KIND[w.kind] ? w.kind : "ransom";
    const name = h("input", { class: "input", placeholder: "Name (optional)", value: w.name, maxlength: 120 });
    const fields = h("div", { class: "w-fields" });
    const result = h("div", { class: "w-preview" });
    const err = h("p", { class: "w-error hidden" });
    const inputs = {};
    let previewSeq = 0;
    const invalidatePreview = () => { ++previewSeq; result.replaceChildren(); testBtn.disabled = false; };

    const field = (label, help, ctl) => h("label", { class: "w-field" }, h("span", { class: "f-label" }, label), ctl, help ? h("span", { class: "f-help" }, help) : null);
    function drawFields() {
      invalidatePreview();
      const s = kind === w.kind ? w.spec : {};
      if (kind === "ransom") {
        const mk = (key, ph, val) => (inputs[key] = h("input", { class: "input", placeholder: ph, value: val || "" }));
        fields.replaceChildren(
          field("Countries", "Two-letter codes, comma-separated", mk("countries", "DE, AT, CH", (s.countries || settings()?.ransom_countries || []).join(", "))),
          field("Groups", "Empty = all groups", mk("groups", "akira, qilin", (s.groups || []).join(", "))),
          field("Victim name or domain contains", "e.g. a supplier or customer", mk("q", "acme", s.q)),
        );
      } else {
        inputs.terms = h("textarea", { class: "input mono", rows: 4, placeholder: "Fortinet\nIvanti\nCitrix NetScaler\nCVE-2026-12345" });
        inputs.terms.value = (s.terms || []).join("\n");
        fields.replaceChildren(field("CVEs, vendors or products", "One per line. Alerts when CISA adds a matching CVE to the Known Exploited Vulnerabilities catalog.", inputs.terms));
      }
      result.replaceChildren();
    }

    function spec() {
      if (kind === "ransom") return { countries: list(inputs.countries.value), groups: list(inputs.groups.value), q: inputs.q.value.trim() };
      return { terms: list(inputs.terms.value) };
    }
    function autoName(sp) {
      if (kind === "ransom") return `Ransomware: ${[sp.countries.join(", "), sp.groups.join(", "), sp.q].filter(Boolean).join(" · ")}`.slice(0, 80);
      return `KEV: ${sp.terms.join(", ")}`.slice(0, 80);
    }
    const showErr = (m) => { err.textContent = m; err.classList.toggle("hidden", !m); };

    const kindSeg = h("div", { class: "seg w-kinds" }, ...KINDS.map(([k, label, ic]) =>
      h("button", { type: "button", class: k === kind ? "active" : "", onclick: (ev) => {
        kind = k; kindSeg.querySelectorAll("button").forEach((b) => b.classList.toggle("active", b === ev.currentTarget));
        showErr(""); drawFields();
      } }, icon(ic), label)));

    const testBtn = h("button", { type: "button", class: "btn small", onclick: async () => {
      const seq = ++previewSeq;
      showErr(""); testBtn.disabled = true;
      try {
        const r = await api("/api/watches/preview", { method: "POST", body: { kind, spec: spec() } });
        if (seq !== previewSeq) return;
        result.replaceChildren(...[
          h("div", { class: "eyebrow" }, `${r.count} match${r.count === 1 ? "" : "es"} in the last ${r.days} days`),
          r.items.length ? h("ul", { class: "w-alerts compact" }, ...r.items.slice(0, 10).map((a) =>
            h("li", {}, h("div", { class: "w-main" }, h("span", { class: "w-title" }, a.title),
              a.info?.conditions?.length ? h("div", {class:"muted small"}, [a.info.location, ...a.info.conditions].join(" · ")) : null,
              h("div", { class: "w-meta" }, h("span", {}, a.source), a.detail ? h("span", {}, a.detail) : null, h("span", {}, ago(a.happened))))))) : null,
          h("p", { class: "muted small" }, "Saved watches only alert on new items from the next refresh on.")].filter(Boolean));
      } catch (e) { if (seq === previewSeq) showErr(e.message); } finally { if (seq === previewSeq) testBtn.disabled = false; }
    } }, "Test on the last 30 days");

    for (const event of ["input", "click"]) {
      fields.addEventListener(event, invalidatePreview);
    }
    const startWith = h("input", { type: "checkbox" }); startWith.checked = true;
    const saveBtn = h("button", { type: "button", class: "btn primary", onclick: async () => {
      showErr("");
      const sp = spec();
      const body = { name: name.value.trim() || autoName(sp), kind, spec: sp };
      try {
        const saved = existing
          ? await api(`/api/watches/${existing.id}`, { method: "PATCH", body })
          : await api("/api/watches", { method: "POST", body });
        let added = 0;
        if (!existing && startWith.checked) added = (await api(`/api/watches/${saved.id}/backfill`, { method: "POST", body: { days: 7 } })).added;
        closeModal(); toast(existing ? "Watch saved" : `Watching: ${saved.name}` + (startWith.checked ? ` · ${added} match${added === 1 ? "" : "es"} from the last 7 days` : ""));
        st.sel = saved.id; show();
      } catch (e) { showErr(e.message); }
    } }, existing ? "Save" : "Create watch");

    let enabled = null;
    if (existing) {
      enabled = h("input", { type: "checkbox" }); enabled.checked = existing.enabled;
      enabled.addEventListener("change", async () => {
        await api(`/api/watches/${existing.id}`, { method: "PATCH", body: { enabled: enabled.checked } });
        existing.enabled = enabled.checked; show();
      });
    }
    const delBtn = existing ? h("button", { type: "button", class: "btn small warn", onclick: async () => {
      if (!confirm(`Delete the watch “${existing.name}” and its alerts?`)) return;
      await api(`/api/watches/${existing.id}`, { method: "DELETE" });
      closeModal(); st.sel = null; show();
    } }, "Delete") : null;

    drawFields();
    modal(existing ? "Edit watch" : "New watch", h("div", { class: "w-editor" },
      kindSeg, name, fields,
      existing ? null : h("div", { class: "w-field" }, h("label", { class: "switch" }, startWith, h("span"), "Start with matches from the last 7 days"),
        h("span", { class: "f-help" }, "Off: the inbox starts empty and only new hits appear from now on.")),
      err,
      h("div", { class: "w-buttons" }, testBtn, h("span", { class: "spacer" }),
        existing ? h("label", { class: "switch" }, enabled, h("span"), "Active") : null, delBtn, saveBtn),
      result));
    name.focus();
  }

  return { show, open: (prefill) => open(null, prefill) };
}
