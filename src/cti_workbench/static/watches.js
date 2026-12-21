// Watches tab: saved searches (left) and the alert inbox (right), plus the watch editor.
import { h, $, api, ago, toast, icon, modal, closeModal, safeUrl } from "./util.js";
import { countryName } from "./trends.js";
import { queryBuilder, sentence } from "./querybuilder.js";

const KINDS = [
  ["builder", "Query builder", "filter"],
  ["query", "Text search", "search"],
  ["entity", "Actor / malware", "scope"],
  ["ransom", "Ransomware victims", "globe"],
  ["kev", "CISA KEV", "shield"],
];
const KIND = Object.fromEntries(KINDS.map(([k, label, ic]) => [k, { label, ic }]));
const SYNTAX = 'Words match whole words. "exact phrase" · prefix* · AND (or a space) · OR · NOT or -word · ( ) · title:word searches only the headline';

const list = (v) => (Array.isArray(v) ? v : String(v || "").split(/[,\n]/)).map((x) => x.trim()).filter(Boolean);

export function initWatches({ openArticle, openLookup, openEntity, categories, settings, onUnread }) {
  const st = { watches: [], sel: null, unreadOnly: false, entities: null, lists: null };

  async function entitiesList() {
    st.entities = await api("/api/entities");
    return st.entities;
  }
  async function keywordLists() {
    st.lists = await api("/api/keywords");
    return st.lists;
  }

  function describe(w) {
    const s = w.spec;
    const deep = s.fulltext || s.where === "full" ? " · full text" : "";
    if (w.kind === "builder") return sentence(s, { ents: st.entities || [], lists: st.lists || [] }).replace(/^Stories naming /, "") + (s.categories?.length ? ` · in ${s.categories.join(", ")}` : "") + deep;
    if (w.kind === "query") return s.q + (s.categories?.length ? ` · in ${s.categories.join(", ")}` : "") + deep;
    if (w.kind === "entity") return ((st.entities || []).find((e) => e.id === s.entity)?.name || s.entity) + deep;
    if (w.kind === "ransom") return [s.countries?.join(", "), s.sectors?.join(", "), s.groups?.join(", "), s.q && `“${s.q}”`].filter(Boolean).join(" · ");
    return s.terms.join(", ");
  }

  // ----- tab -----
  async function show() {
    const r = await api("/api/watches");
    st.watches = r.watches;
    if (st.sel && !st.watches.some((w) => w.id === st.sel)) st.sel = null;
    if (st.watches.some((w) => w.kind === "entity" || w.kind === "builder")) await entitiesList().catch(() => {});
    if (st.watches.some((w) => w.kind === "builder")) await keywordLists().catch(() => {});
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
        h("p", {}, "Choose an example, adjust the terms and test it before saving."),
        h("div", { class: "w-templates" },
          ...[
            ["Exploited vulnerabilities", "kev", { terms: ["Microsoft", "Fortinet", "Ivanti"] }],
            ["VPN zero-days", "query", { q: '(FortiGate OR "Ivanti Connect Secure" OR NetScaler) AND (zero-day OR "actively exploited")' }],
            ["Regional ransomware", "ransom", { countries: settings()?.ransom_countries || ["DE", "AT", "CH"] }],
            ["Identity attacks", "query", { q: '("Entra ID" OR Okta) AND (phishing OR "token theft" OR "MFA bypass")' }],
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
        filter("kind","Watch type",[["","All types"],...KINDS]),h("label",{class:"w-date"},"From",filter("start","From")),h("label",{class:"w-date"},"To",filter("end","To"))),
      r.briefing ? h("section", { class: "w-brief" },
        h("strong", {}, "Last 24 hours · unique items"),
        h("div", { class: "w-counts" }, ...[["news", "News"], ["kev", "KEV additions"], ["ransom", "Ransomware claims"]]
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
          a.kind === "entity" ? null : i.group_entity ? entChip(i.group_entity, i.group_name, "ransomware") : h("span", { class: "tag outline" }, i.group),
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
    const w = existing || { name: prefill.name || "", kind: prefill.kind || "builder", spec: prefill.spec || {}, enabled: true };
    let kind = w.kind;
    const name = h("input", { class: "input", placeholder: "Name (optional)", value: w.name, maxlength: 120 });
    const fields = h("div", { class: "w-fields" });
    const result = h("div", { class: "w-preview" });
    const err = h("p", { class: "w-error hidden" });
    const ents = await entitiesList().catch(() => []);
    const lists = await keywordLists().catch(() => []);
    const collections = await api("/api/catalog/collections").catch(() => []);
    const inputs = {};
    let qb = null, previewTimer = null, previewSeq = 0;

    // Live preview for the builder: count, stories per day and the first matches, as you build.
    function invalidatePreview() {
      ++previewSeq;
      clearTimeout(previewTimer);
      result.classList.remove("busy");
      result.replaceChildren();
      testBtn.disabled = false;
      showErr("");
    }
    const previewSoon = () => { invalidatePreview(); previewTimer = setTimeout(livePreview, 350); };
    async function livePreview() {
      const sp = qb.spec(), seq = ++previewSeq;
      inputs.sentence.textContent = qb.sentence() ? qb.sentence() + "." : "";
      if (sp.groups ? sp.groups.some(g => !g.length) : !sp.rows.some(r => r.op === "any")) {
        result.replaceChildren(h("p", { class: "muted small" }, "Add a condition to each group. The matches of the last 30 days show up here as you build."));
        return;
      }
      result.classList.add("busy");
      try {
        const r = await api("/api/watches/preview", { method: "POST", body: { kind: "builder", spec: sp } });
        if (seq !== previewSeq) return;
        showErr("");
        result.replaceChildren(previewView(r, sp.where === "full"));
      } catch (e) { if (seq === previewSeq) showErr(e.message); }
      finally { if (seq === previewSeq) result.classList.remove("busy"); }
    }
    function previewView(r, full) {
      const max = Math.max(1, ...r.per_day);
      const marked = (parts) => parts.map((p) => (p.m ? h("mark", {}, p.t) : p.t));
      return h("div", { class: "qb-preview" },
        h("div", { class: "qb-stat" },
          h("b", {}, r.count), ` ${r.count === 1 ? "story" : "stories"} in the last ${r.days} days`,
          r.count ? h("span", { class: "muted" }, ` · ${r.sources} source${r.sources === 1 ? "" : "s"} · about ${(r.count / r.days * 7).toFixed(r.count / r.days * 7 < 10 ? 1 : 0)} a week`) : null),
        h("div", { class: "qb-bars", title: "Matches per day, last 30 days" }, ...r.per_day.map((n, i) =>
          h("span", { class: n ? "" : "zero", style: `height:${n ? Math.max(12, (n / max) * 100) : 4}%`, title: `${new Date(Date.now() - (r.days - 1 - i) * 864e5).toLocaleDateString(undefined, { day: "numeric", month: "short" })}: ${n}` }))),
        r.items.length ? h("ul", { class: "w-alerts compact" }, ...r.items.slice(0, 6).map((a) => {
          const i = a.info || {};
          return h("li", {}, h("div", { class: "w-main" },
            h("span", { class: "w-title" }, ...(i.title_marks?.some((p) => p.m) ? marked(i.title_marks) : [a.title])),
            h("div", { class: "w-meta" }, h("span", {}, a.source), a.detail ? h("span", {}, a.detail) : null, h("span", {}, ago(a.happened))),
            i.conditions?.length ? h("div", {class:"muted small"}, [i.location, ...i.conditions].join(" · ")) : null,
            i.snippet?.length ? h("p", { class: "w-why" }, ...marked(i.snippet)) : null));
        })) : h("p", { class: "muted small" }, "Nothing in the last 30 days. It still alerts when a matching story comes in."),
        r.coverage ? h("p", {class:"muted small"}, `${r.coverage.cached} cached · ${r.coverage.feed_only} feed only`) : null,
        full ? h("p", { class: "muted small" }, "The preview uses cached full text when available and otherwise checks headlines and summaries.") : null);
    }

    const deepSwitch = (on) => {
      inputs.fulltext = h("input", { type: "checkbox" }); inputs.fulltext.checked = !!on;
      return h("div", { class: "w-field" }, h("label", { class: "switch" }, inputs.fulltext, h("span"), "Also search the full story"),
        h("span", { class: "f-help" }, "Turmfalke tries to open up to 60 eligible articles per refresh and reads the story itself, without menus and sidebars. Finds more, but each article page gets a normal visit from Turmfalke."));
    };
    const field = (label, help, ctl) => h("label", { class: "w-field" }, h("span", { class: "f-label" }, label), ctl, help ? h("span", { class: "f-help" }, help) : null);
    function drawFields() {
      invalidatePreview();
      const s = kind === w.kind ? w.spec : {};
      testBtn.classList.toggle("hidden", kind === "builder");
      if (kind === "builder") {
        qb = queryBuilder({ spec: s, ents, lists, collections, categories: categories(), onChange: previewSoon });
        inputs.sentence = h("p", { class: "qb-sentence" });
        fields.replaceChildren(qb.el, inputs.sentence);
        result.replaceChildren();
        livePreview();
        return;
      }
      if (kind === "query") {
        inputs.q = h("textarea", { class: "input mono", rows: 3, placeholder: '(Fortinet OR FortiGate OR FortiOS) AND (zero-day OR "actively exploited")' });
        inputs.q.value = s.q || "";
        const cats = new Set(s.categories || []);
        inputs.cats = cats;
        const chips = h("div", { class: "chips" }, ...categories().map((c) => {
          const b = h("button", { type: "button", class: "chip" + (cats.has(c) ? " active" : ""), onclick: () => { cats.has(c) ? cats.delete(c) : cats.add(c); b.classList.toggle("active"); } }, c);
          return b;
        }));
        fields.replaceChildren(field("Search", SYNTAX, inputs.q), field("Only in categories", "None selected = all feeds", chips), deepSwitch(s.fulltext));
      } else if (kind === "entity") {
        const dl = h("datalist", { id: "w-entities" }, ...ents.map((e) => h("option", { value: e.name }, `${e.type}${e.aliases.length ? " · " + e.aliases.slice(0, 3).join(", ") : ""}`)));
        inputs.entity = h("input", { class: "input", list: "w-entities", placeholder: "APT28, Akira, Fortinet…", autocomplete: "off" });
        inputs.entity.value = ents.find((e) => e.id === s.entity)?.name || "";
        fields.replaceChildren(field("Actor, malware, ransomware group or vendor", "Matches the name and all its aliases. For a ransomware group, its new leak-site victims count too.", inputs.entity), dl, deepSwitch(s.fulltext));
      } else if (kind === "ransom") {
        const mk = (key, ph, val) => (inputs[key] = h("input", { class: "input", placeholder: ph, value: val || "" }));
        fields.replaceChildren(
          field("Countries", "Two-letter codes, comma-separated", mk("countries", "DE, AT, CH", (s.countries || settings()?.ransom_countries || []).join(", "))),
          field("Groups", "Empty = all groups", mk("groups", "akira, qilin", (s.groups || []).join(", "))),
          field("Victim names or domains", "One per line or comma-separated: your company, suppliers, customers or their domains. Any of them alerts.", inputs.q = h("textarea", { class: "input", rows: 4, placeholder: "Acme\nexample.de\nGlobex Logistics" })),
        );
        inputs.q.value = list(s.q || "").join("\n");
      } else {
        inputs.terms = h("textarea", { class: "input mono", rows: 4, placeholder: "Fortinet\nIvanti\nCitrix NetScaler\nCVE-2026-12345" });
        inputs.terms.value = (s.terms || []).join("\n");
        fields.replaceChildren(field("CVEs, vendors or products", "One per line. Alerts when CISA adds a matching CVE to the Known Exploited Vulnerabilities catalog.", inputs.terms));
      }
      result.replaceChildren();
    }

    function spec() {
      if (kind === "builder") return qb.spec();
      if (kind === "query") return { q: inputs.q.value.trim(), categories: [...inputs.cats], fulltext: inputs.fulltext.checked };
      if (kind === "entity") {
        const v = inputs.entity.value.trim().toLowerCase();
        const e = ents.find((x) => x.name.toLowerCase() === v || x.aliases.some((a) => a.toLowerCase() === v));
        return { entity: e?.id || "", fulltext: inputs.fulltext.checked };
      }
      if (kind === "ransom") return { countries: list(inputs.countries.value), groups: list(inputs.groups.value), q: list(inputs.q.value).join(", ") };
      return { terms: list(inputs.terms.value) };
    }
    function autoName(sp) {
      if (kind === "builder") return qb.sentence().replace(/^Stories naming /, "").slice(0, 80) || "Query";
      if (kind === "query") return sp.q.slice(0, 60);
      if (kind === "entity") return ents.find((e) => e.id === sp.entity)?.name || "Actor";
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
          r.coverage ? h("p", {}, `${r.coverage.cached} cached · ${r.coverage.feed_only} feed only`) : null,
          r.items.length ? h("ul", { class: "w-alerts compact" }, ...r.items.slice(0, 10).map((a) =>
            h("li", {}, h("div", { class: "w-main" }, h("span", { class: "w-title" }, a.title),
              a.info?.conditions?.length ? h("div", {class:"muted small"}, [a.info.location, ...a.info.conditions].join(" · ")) : null,
              h("div", { class: "w-meta" }, h("span", {}, a.source), a.detail ? h("span", {}, a.detail) : null, h("span", {}, ago(a.happened))))))) : null,
          h("p", { class: "muted small" }, "Saved watches only alert on new items from the next refresh on." +
            (inputs.fulltext?.checked && kind !== "ransom" && kind !== "kev" ? " The test uses cached full text when available and otherwise checks headlines and summaries." : ""))].filter(Boolean));
      } catch (e) { if (seq === previewSeq) showErr(e.message); } finally { if (seq === previewSeq) testBtn.disabled = false; }
    } }, "Test on the last 30 days");

    for (const event of ["input", "click"]) {
      fields.addEventListener(event, () => { if (kind !== "builder") invalidatePreview(); });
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
    (kind === "entity" ? inputs.entity : kind === "query" ? inputs.q : name).focus();
  }

  return { show, open: (prefill) => open(null, prefill) };
}
