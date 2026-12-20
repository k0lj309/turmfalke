import { articleRowRenderer, highlight } from "./articles.js";
import { initAdmin } from "./admin.js";
import { initCatalog } from "./catalog.js";
import { TYPE_LABELS, lookupLinks, lookupConfig, builtinServices } from "./tools.js";

import { h, $, $$, safeUrl, ext, tag, api, ago, fmtDate, toast, copy, modal, closeModal, icon, setIcon } from "./util.js";
import { initTrends } from "./trends.js";
import { initWatches } from "./watches.js";

const isPhone = () => matchMedia("(max-width: 700px), (max-height: 500px) and (pointer: coarse)").matches;
const isCompact = () => matchMedia("(max-width: 1280px)").matches || isPhone(); // filters live in a drawer

// Defang a value for safe sharing (mirrors ioc.py closely enough for UI use)
function defangValue(v) {
  const s = v.replace(/^http/i, "hxxp");
  if (s.includes("://")) {
    const [scheme, rest] = s.split(/:\/\/(.*)/s);
    const i = rest.indexOf("/");
    const host = i < 0 ? rest : rest.slice(0, i);
    return `${scheme}://${host.replaceAll(".", "[.]")}${i < 0 ? "" : rest.slice(i)}`;
  }
  if (s.includes("@")) {
    const [u, d] = s.split("@");
    return `${u}[@]${d.replaceAll(".", "[.]")}`;
  }
  return s.replaceAll(".", "[.]");
}
// ---------- state ------------------------------------------------------------
const prefs = JSON.parse(localStorage.getItem("ctiwb-prefs") || "{}");
const state = {
  view: prefs.view || "all",
  category: prefs.category || "",
  feed: prefs.feed || "",
  days: String(prefs.days || "3"),
  sort: prefs.sort || "priority",
  unread: prefs.unread ?? false,
  group: prefs.group ?? true,
  theme: document.documentElement.dataset.theme,
  themeSetting: prefs.theme || "auto",
  settings: null,
  adminSec: prefs.adminSec || "general",
  notify: prefs.notify ?? false,
  q: "",
  items: [],
  counts: {},
  sel: -1,
  limit: 150,
  lists: [],
  feeds: [],
  lastRefresh: null,
  cursor: null,
  seenAlerts: new Set(),
  fetching: false,
};
function savePrefs() {
  const { view, category, feed, days, sort, unread, group, notify, adminSec } = state;
  localStorage.setItem("ctiwb-prefs", JSON.stringify({ view, category, feed, days, sort, unread, group, notify, adminSec, theme: state.themeSetting }));
}
const DAY_LABEL = { 0: "all time", 1: "24 hours", 3: "3 days", 7: "7 days", 30: "30 days" };
const TIER = {
  3: ["High priority", "#e0772f"],
  2: ["Medium", "#f2b43d"],
  1: ["Low", "#7a828e"],
  0: ["Other news", null],
};

// ---------- tabs & theme -------------------------------------------------------
function showTab(name) {
  $$("[data-tab]").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  $$(".tabpanel").forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${name}`));
  if (name === "catalog") {  // the Catalog lives in Settings
    state.adminSec = "catalog";
    return showTab("settings");
  }
  if (name === "settings") loadAdmin();
  if (name === "trends") trendsUI.show();
  if (name === "watches") watchesUI.show();
  closeDrawer();
}
$$("[data-tab]").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));

function applyTheme(setting) {
  state.themeSetting = setting;
  state.theme = setting === "auto" ? (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark") : setting;
  document.documentElement.dataset.theme = state.theme;
  savePrefs();
}
function toggleTheme() {
  const next = state.theme === "dark" ? "light" : "dark";
  applyTheme(next);
  saveSetting({ theme: next }, { quiet: true });
}
$("#btn-theme").addEventListener("click", toggleTheme);

// ---------- sidebar & KPIs -------------------------------------------------------
const VIEWS = [
  ["all", "All articles", "inbox"],
  ["high", "High priority", "alert"],
  ["matched", "Keyword matches", "tag"],
  ["kev", "CISA KEV", "shield"],
  ["notes", "My notes", "pencil"],
  ["starred", "Starred", "star"],
  ["unmatched", "No match", "circle-dashed"],
];

function countEl(key) {
  const c = state.counts;
  const total = c[key] ?? 0;
  const unread = c[`u:${key}`] ?? 0;
  return h("span", { class: "count", title: `${unread} unread of ${total}` },
    unread ? h("b", {}, unread) : String(total || ""));
}

function renderSidebar() {
  $("#views").replaceChildren(
    ...VIEWS.map(([key, label, glyph]) =>
      h("li", { class: state.view === key ? "active" : "", onclick: () => setView(key) },
        h("span", { class: "icon" }, icon(glyph)), h("span", { class: "label" }, label), countEl(key))
    )
  );
  const prioLabel = { 3: "HIGH", 2: "MED", 1: "LOW" };
  $("#lists").replaceChildren(
    ...state.lists.filter((l) => l.enabled).map((l) =>
      h("li", { class: state.view === `list:${l.id}` ? "active" : "", onclick: () => setView(`list:${l.id}`), title: l.terms.join(", ") },
        h("span", { class: "dot", style: `background:${l.color}` }),
        h("span", { class: "label" }, l.name),
        h("span", { class: `prio-badge p${l.priority}` }, prioLabel[l.priority]),
        countEl(String(l.id)))
    )
  );
  const cats = [...new Set(state.feeds.filter((f) => f.enabled).map((f) => f.category))].sort();
  $("#categories").replaceChildren(
    ...["", ...cats].map((cat) =>
      h("button", { class: "chip" + (state.category === cat ? " active" : ""), onclick: () => { state.category = cat; state.feed = ""; refreshList(); } }, cat || "All")
    )
  );
  const sel = $("#source");
  const feeds = state.feeds.filter((f) => f.enabled && (!state.category || f.category === state.category));
  sel.replaceChildren(
    h("option", { value: "" }, "All sources"),
    ...feeds.map((f) => h("option", { value: f.id }, `${f.name}${f.unread ? `  ·  ${f.unread}` : ""}`))
  );
  sel.value = state.feed;
  $("#tab-unread").textContent = state.counts.unread || "";
  renderKpis();
}

function renderKpis() {
  const c = state.counts;
  const kpi = (cls, label, value, sub, active, onclick, dot) =>
    h("button", { class: `kpi ${cls}${active ? " active" : ""}`, onclick, title: typeof label === "string" ? label : "High priority" },
      h("div", { class: "k-label" }, dot ? h("span", { class: "k-dot", style: `background:${dot}` }) : null, label),
      h("div", { class: "k-val" }, value ?? 0),
      h("div", { class: "k-sub" }, sub));
  $("#kpis").replaceChildren(
    kpi("", "Unread", c["u:all"], `of ${c.all ?? 0} in ${DAY_LABEL[state.days] || state.days + " days"}`,
      state.view === "all" && state.unread, () => { state.view = "all"; setUnread(true); }),
    kpi("hot", ["High", h("span", { class: "k-opt" }, " priority")], c["u:high"], `unread · ${c.high ?? 0} total`,
      state.view === "high", () => setView("high"), "#e0772f"),
    kpi("crit", "KEV CVEs", c.kev, `stories · ${c["u:kev"] ?? 0} unread`,
      state.view === "kev", () => setView("kev"), "#e5484d"),
    kpi("", "Last 24h", c.today, "new stories",
      state.days === "1", () => { setSeg("days", "1"); }),
  );
}

function setView(v) { state.view = v; refreshList(); }
function setUnread(on) { state.unread = on; $("#unread").checked = on; refreshList(); }

// segmented controls
function initSeg(id, key) {
  const root = $(`#${id}`);
  const paint = () => root.querySelectorAll("button").forEach((b) => b.classList.toggle("active", b.dataset.v === state[key]));
  root.addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (b) { state[key] = b.dataset.v; paint(); refreshList(); }
  });
  paint();
  return paint;
}
const segPaint = { days: initSeg("days", "days"), sort: initSeg("sort", "sort") };
function setSeg(key, v) { state[key] = v; segPaint[key](); refreshList(); }

// ---------- article list -------------------------------------------------------
const excluded = new Set(JSON.parse(localStorage.getItem("excludedFeeds") || "[]"));
const excludeBtn = h("button", {class:"btn small", onclick: () => {
  modal("Exclude sources from News", h("div", {}, ...state.feeds.filter(f=>f.enabled).map(f=>
    h("label", {class:"row"}, h("input", {type:"checkbox", checked:excluded.has(f.id), onchange:e=>{
      if (e.target.checked) excluded.add(f.id); else excluded.delete(f.id);
      localStorage.setItem("excludedFeeds", JSON.stringify([...excluded]));
      excludeBtn.textContent = "Exclude (" + excluded.size + ")";
      refreshList();
    }}), f.name))));
}}, "Exclude (" + excluded.size + ")");
$("#source").after(excludeBtn);
let loadSeq = 0;
async function loadArticles({ keepSelection = true } = {}) {
  const seq = ++loadSeq;
  const selId = keepSelection && state.items[state.sel]?.id;
  const p = new URLSearchParams({ days: state.days, sort: state.sort, group: state.group, unread: state.unread, limit: 2000 });
  if (state.view.startsWith("list:")) p.set("list", state.view.slice(5));
  else if (state.view === "starred") p.set("starred", "true");
  else p.set("list", state.view);
  if (state.category) p.set("category", state.category);
  if (state.feed) p.set("feed", state.feed);
  if (!state.feed) p.set("exclude", [...excluded].join(","));
  if (state.q) p.set("q", state.q);
  const data = await api(`/api/articles?${p}`);
  if (seq !== loadSeq) return; // a newer request superseded this one
  state.items = data.items;
  state.counts = data.counts;
  state.sel = selId ? state.items.findIndex((i) => i.id === selId) : -1;
  renderSidebar();
  renderList();
  if (state.sel < 0) renderDetail(null);
}

function refreshList() {
  savePrefs();
  state.limit = 150;
  loadArticles({ keepSelection: false }).catch((e) => toast(`Loading failed: ${e.message}`));
}

function sectionKey(it) {
  if (state.sort === "priority") return String(it.tier);
  const d = new Date(it.published);
  const today = new Date(); today.setHours(0, 0, 0, 0);
  const diff = Math.round((today - new Date(d.getFullYear(), d.getMonth(), d.getDate())) / 86400000);
  if (diff <= 0) return "Today";
  if (diff === 1) return "Yesterday";
  return d.toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "short" });
}
function sectionHead(key, n) {
  if (state.sort === "priority") {
    const [label, color] = TIER[key];
    return h("li", { class: "sec-head" }, color ? h("span", { class: "k-dot", style: `background:${color}` }) : null, label, h("span", { class: "n" }, `· ${n}`));
  }
  return h("li", { class: "sec-head" }, key, h("span", { class: "n" }, `· ${n}`));
}

const rowFor = articleRowRenderer(state, select, toggleStar);

function renderList() {
  const ul = $("#articles");
  const shown = state.items.slice(0, state.limit);
  const sectionCounts = {};
  for (const it of state.items) { const k = sectionKey(it); sectionCounts[k] = (sectionCounts[k] || 0) + 1; }
  const nodes = [];
  let lastKey = null;
  shown.forEach((it, idx) => {
    const key = sectionKey(it);
    if (key !== lastKey) { nodes.push(sectionHead(key, sectionCounts[key])); lastKey = key; }
    nodes.push(rowFor(it, idx));
  });
  ul.replaceChildren(...nodes);
  if (state.items.length > state.limit) {
    ul.append(h("li", { class: "load-more" }, h("button", { class: "btn small", onclick: () => { state.limit += 300; renderList(); } }, `Show ${Math.min(300, state.items.length - state.limit)} more`)));
  }
  if (!shown.length) {
    ul.append(h("li", { class: "empty-state" },
      state.lastRefresh
        ? [h("div", { class: "big" }, "Nothing here"), "No stories match these filters. Try a longer time window or turn off “Unread only”."]
        : [h("div", { class: "big" }, "Fetching feeds…"), "The first fetch takes about 30 seconds."]));
  }
  const grouped = state.items.reduce((n, i) => n + i.dupes.length, 0);
  $("#list-count").textContent = `${state.items.length} stories` + (grouped ? ` · ${grouped} folded` : "");
}

function updateRow(idx) {
  const old = $(`#articles li[data-idx="${idx}"]`);
  if (old) old.replaceWith(rowFor(state.items[idx], idx));
}

async function setRead(idx, read) {
  const it = state.items[idx];
  if (!it || it.read === read) return;
  it.read = read;
  state.counts.unread = Math.max(0, (state.counts.unread || 0) + (read ? -1 : 1));
  $("#tab-unread").textContent = state.counts.unread || "";
  updateRow(idx);
  const ids = [it.id, ...(read ? it.dupes.map((d) => d.id) : [])];
  await api("/api/articles/mark-read", { method: "POST", body: { ids, read } });
}

async function toggleStar(idx) {
  const it = state.items[idx];
  it.starred = !it.starred;
  updateRow(idx);
  if (idx === state.sel) renderActionbar(it);
  await api(`/api/articles/${it.id}`, { method: "PATCH", body: { starred: it.starred } });
}

function select(idx, { scroll = false } = {}) {
  const previous = state.items[state.sel];
  if (previous) saveDraft(previous.id);
  if (idx < 0 || idx >= state.items.length) return;
  const prev = state.sel;
  state.sel = idx;
  if (idx >= state.limit) { state.limit = idx + 50; renderList(); }
  if (prev >= 0) updateRow(prev);
  updateRow(idx);
  const it = state.items[idx];
  renderDetail(it);
  if (isPhone() && history.state?.article !== it.id) history.pushState({ article: it.id }, "");
  if (scroll) $(`#articles li[data-idx="${idx}"]`)?.scrollIntoView({ block: "nearest" });
  if (!it.read && state.settings?.mark_read_on_open !== false) setRead(idx, true).then(() => renderActionbar(it)).catch(() => {});
}

// ---------- detail -------------------------------------------------------------
function emptyDetail() {
  const keys = [["J", "K", "next / previous"], ["O", null, "open article"], ["S", null, "star"], ["E", null, "extract IOCs"], ["L", null, "look up an indicator"], ["?", null, "all shortcuts"]];
  return h("div", { class: "empty" },
    h("div", { class: "glyph" }, icon("scope")),
    h("div", { class: "big" }, "Select a story to read"),
    h("div", { class: "keys" }, ...keys.flatMap(([a, b, d]) => [
      h("span", {}, h("span", { class: "kbd" }, a), b ? [" ", h("span", { class: "kbd" }, b)] : null),
      h("span", { class: "muted" }, d)])));
}

function renderActionbar(it) {
  const bar = $("#actionbar");
  if (!bar) return;
  const idx = state.items.indexOf(it);
  bar.replaceChildren(
    h("button", { class: "btn small ghost only-mobile", onclick: closeDetail }, icon("arrow-left"), "Back"),
    ext(it.link, ["Open article", icon("external")], "btn small primary"),
    // labels hide on phones (icons only) so the whole bar fits one row
    h("button", { class: "btn small ghost", onclick: () => toggleStar(idx), title: "Star (S)", "aria-label": it.starred ? "Unstar" : "Star" },
      icon("star", it.starred ? "filled" : ""), h("span", { class: "lbl" }, it.starred ? "Starred" : "Star")),
    h("button", { class: "btn small ghost", onclick: () => setRead(idx, !it.read).then(() => renderActionbar(it)), title: "Toggle read (M)", "aria-label": it.read ? "Mark unread" : "Mark read" },
      icon(it.read ? "circle-dashed" : "check"), h("span", { class: "lbl" }, it.read ? "Mark unread" : "Mark read")),
    h("button", { class: "btn small ghost", onclick: () => copy(`${it.title}\n${it.link}`, "Title + link copied"), title: "Copy title + link", "aria-label": "Copy link" },
      icon("copy"), h("span", { class: "lbl" }, "Copy link")),
    h("span", { class: "spacer" }),
    h("button", { class: "icon-btn", title: "Previous (K)", "aria-label": "Previous story", onclick: () => select(state.sel - 1, { scroll: true }) }, icon("chevron-up")),
    h("button", { class: "icon-btn", title: "Next (J)", "aria-label": "Next story", onclick: () => select(state.sel + 1, { scroll: true }) }, icon("chevron-down")),
    h("button", { class: "icon-btn", title: "Close (Esc)", "aria-label": "Close", onclick: closeDetail }, icon("x")),
  );
}

function closeDetail() {
  if (isPhone() && history.state?.article) return history.back(); // popstate does the rest
  const p = state.sel;
  state.sel = -1;
  if (p >= 0) updateRow(p);
  renderDetail(null);
}
window.addEventListener("popstate", () => {
  if (state.sel >= 0 && !history.state?.article && isPhone()) { const p = state.sel; state.sel = -1; updateRow(p); renderDetail(null); }
});

// phone: sidebar as a drawer
function openDrawer() { $("#sidebar").classList.add("open"); $("#drawer-backdrop").classList.add("show"); }
function closeDrawer() { $("#sidebar")?.classList.remove("open"); $("#drawer-backdrop")?.classList.remove("show"); }
$("#btn-filters").addEventListener("click", openDrawer);
$("#drawer-backdrop").addEventListener("click", closeDrawer);
$("#sidebar").addEventListener("click", (e) => { if (isCompact() && e.target.closest("li, .chip")) setTimeout(closeDrawer, 120); });

const drafts = new Map();
async function saveDraft(id, keepalive = false) {
  const d = drafts.get(id);
  if (!d || d.busy) return;
  clearTimeout(d.timer);
  d.busy = true;
  const value = d.value;
  d.status.textContent = "Saving…";
  try {
    await api("/api/articles/" + id, {method:"PATCH", body:{note:value}, keepalive});
    if (value === d.value) {
      if (localStorage.getItem("kestrel-note-" + id) === value) localStorage.removeItem("kestrel-note-" + id);
      drafts.delete(id);
      d.status.textContent = "Saved";
      const i = state.items.findIndex(a => a.id === id);
      if (i >= 0) { state.items[i].note = value; updateRow(i); }
    }
  } catch {
    d.status.replaceChildren("Save failed ", h("button", {class:"btn small", onclick:()=>saveDraft(id)}, "Retry"));
  } finally {
    d.busy = false;
    if (value !== d.value) saveDraft(id);
  }
}
window.addEventListener("pagehide", () => drafts.forEach((_, id) => saveDraft(id, true)));
function renderDetail(it) {
  const pane = $("#detail");
  if (!it) { pane.replaceChildren(emptyDetail()); return; }
  const words = it.matches.flatMap((m) => m.words).concat(it.cves);
  const idx = state.items.indexOf(it);

  const iocBox = h("div", { id: "ioc-box" });
  const cveBox = h("div", { class: "ioc-group" });
  if (it.cves.length) {
    cveBox.append(...it.cves.map((c) => h("div", { class: "ioc" },
      h("span", { class: "val" }, c),
      it.kev.includes(c) ? h("span", { class: "tag solid-kev" }, "KEV") : null,
      h("span", { class: "epss", "data-cve": c }),
      h("span", { class: "spacer" }),
      ...lookupLinks("cve", c).slice(0, 5).map(([n, u]) => ext(u, n, "lk")))));
    loadEpss(it.cves, cveBox);
  }

  const saved = h("span", { class: "saved", role:"status" });
  const note = h("textarea", { class: "input note", placeholder: "Your notes — saved automatically, searchable, and included in the digest" });
  const key = "kestrel-note-" + it.id;
  note.maxLength = 20000;
  note.value = drafts.get(it.id)?.value ?? localStorage.getItem(key) ?? it.note ?? "";
  function queue() {
    const d = drafts.get(it.id) || {};
    drafts.set(it.id, d);
    clearTimeout(d.timer);
    d.status = saved;
    d.value = note.value;
    saved.textContent = "Saving…";
    d.timer = setTimeout(() => saveDraft(it.id), 600);
    localStorage.setItem(key, d.value);
  }
  if (drafts.has(it.id) || localStorage.getItem(key) !== null) queue();
  note.addEventListener("blur", () => saveDraft(it.id));
  note.addEventListener("input", queue);

  pane.replaceChildren(
    h("div", { class: "actionbar", id: "actionbar" }),
    h("div", { class: "detail-body" },
      h("div", { class: "eyebrow" }, h("span", { class: "src" }, it.source), h("span", { class: "sep" }, "·"), h("span", {}, it.category), h("span", { class: "sep" }, "·"), h("span", { title: ago(it.published) }, fmtDate(it.published))),
      h("h1", {}, ext(it.link, it.title)),
      it.matches.length || it.kev.length ? h("div", { class: "why" },
        h("div", { class: "eyebrow" }, "Why you're seeing this"),
        it.kev.length ? h("div", { class: "match-row" }, h("span", { class: "tag solid-kev" }, "KEV"), `${it.kev.join(", ")} ${it.kev.length > 1 ? "are" : "is"} in CISA's Known Exploited Vulnerabilities catalog`) : null,
        ...it.matches.map((m) => h("div", { class: "match-row" }, tag(m.color, m.name), ...m.words.map((w) => h("span", { class: "tag outline" }, w))))) : null,
      it.entities?.length ? h("div", { class: "mentioned" }, h("span", { class: "eyebrow" }, "Mentioned"),
        ...it.entities.map((e) => h("button", { class: `chip ent ent-${e.type}`, title: "Open profile", onclick: () => { showTab("trends"); trendsUI.openEntity(e.id); } }, e.name))) : null,
      h("div", { class: "summary" }, highlight(it.summary || "(This feed has no summary. Open the article to read it.)", words)),
      it.dupes.length ? h("div", { class: "section" },
        h("h3", {}, `Also reported by · ${it.dupes.length}`),
        h("ul", { class: "dupes" }, ...it.dupes.map((d) => h("li", {}, h("span", { class: "src" }, d.source), ext(d.link, d.title), h("span", { class: "muted" }, ` · ${ago(d.published)}`))))) : null,
      it.cves.length ? h("div", { class: "section" }, h("h3", {}, `CVEs · ${it.cves.length}`), cveBox) : null,
      h("div", { class: "section" },
        h("div", { class: "section-head" }, h("h3", {}, "Indicators"),
          h("button", { class: "btn small", id: "btn-iocs", onclick: () => extractArticleIocs(it, iocBox) }, "Extract from full article", h("span", { class: "kbd" }, "E"))),
        iocBox),
      h("div", { class: "section" }, h("div", { class: "section-head" }, h("h3", {}, "Notes"), saved), note),
    ),
  );
  renderActionbar(it);
  pane.scrollTop = 0;
}

async function loadEpss(cves, container) {
  try {
    const data = await api(`/api/cve?ids=${encodeURIComponent(cves.join(","))}`);
    for (const [cve, info] of Object.entries(data)) {
      const span = container.querySelector(`.epss[data-cve="${cve}"]`);
      if (!span) continue;
      if (info.epss) {
        span.textContent = `EPSS ${(info.epss.score * 100).toFixed(1)}%`;
        span.title = `Exploitation probability in the next 30 days. Percentile: ${(info.epss.percentile * 100).toFixed(1)}`;
        span.classList.toggle("hi", info.epss.score >= 0.1);
      }
      if (info.kev && !span.previousElementSibling?.classList.contains("solid-kev")) {
        span.before(h("span", { class: "tag solid-kev", title: `${info.kev.vendor} ${info.kev.product}, added ${info.kev.date_added}` }, "KEV"));
      }
    }
  } catch { /* EPSS is best-effort */ }
}

async function extractArticleIocs(it, box) {
  const btn = $("#btn-iocs");
  if (btn) { btn.disabled = true; btn.firstChild.textContent = "Reading article…"; }
  try {
    const data = await api(`/api/articles/${it.id}/iocs`);
    box.replaceChildren();
    if (data.error) box.append(h("p", { class: "muted small" }, data.error));
    renderIocs(box, data.iocs, data.kev);
    if (!Object.keys(data.iocs).length) box.append(h("p", { class: "muted small" }, "No indicators found. Domains and URLs only count when the article defangs them (evil[.]com), to keep news noise out."));
  } catch (e) {
    box.replaceChildren(h("p", { class: "muted small" }, `Failed: ${e.message}`));
  } finally {
    if (btn) { btn.disabled = false; btn.firstChild.textContent = "Extract from full article"; }
  }
}

// ---------- IOC rendering (shared by article view, profiles and the lookup) -------
function renderIocs(box, iocs, kev = {}) {
  const order = ["cve", "ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5", "email", "asn", "attack"];
  const allVals = [];
  for (const type of order) {
    const vals = iocs[type];
    if (!vals?.length) continue;
    allVals.push(...vals.map((v) => [type, v]));
    const defangable = ["ipv4", "ipv6", "domain", "url", "email"].includes(type);
    const group = h("div", { class: "ioc-group" },
      h("div", { class: "ioc-group-head" },
        TYPE_LABELS[type] || type, h("span", { class: "cnt" }, vals.length), h("span", { class: "spacer" }),
        h("button", { class: "btn small ghost", onclick: () => copy(vals.join("\n"), `${vals.length} copied`) }, "Copy"),
        defangable ? h("button", { class: "btn small ghost", onclick: () => copy(vals.map(defangValue).join("\n"), `${vals.length} copied (defanged)`) }, "Copy defanged") : null));
    for (const v of vals.slice(0, 300)) {
      group.append(h("div", { class: "ioc" },
        h("span", { class: "val" }, v),
        type === "cve" && kev[v] ? h("span", { class: "tag solid-kev", title: `${kev[v].vendor} ${kev[v].product}, added ${kev[v].date_added}` }, "KEV") : null,
        type === "cve" ? h("span", { class: "epss", "data-cve": v }) : null,
        h("button", { class: "btn small ghost cp", title: "Copy", onclick: () => copy(defangable ? defangValue(v) : v, "Copied" + (defangable ? " (defanged)" : "")) }, icon("copy")),
        h("span", { class: "spacer" }),
        ...lookupLinks(type, v).map(([n, u]) => ext(u, n, "lk"))));
    }
    if (vals.length > 300) group.append(h("div", { class: "ioc muted" }, `…and ${vals.length - 300} more (use Copy)`));
    box.append(group);
  }
  if (allVals.length) {
    const csv = "type,value\n" + allVals.map(([t, v]) => `${t},"${v.replaceAll('"', '""')}"`).join("\n");
    box.prepend(h("div", { class: "ioc-summary" },
      h("strong", {}, `${allVals.length} indicators`),
      h("span", { class: "spacer" }),
      h("button", { class: "btn small ghost", onclick: () => copy(allVals.map(([, v]) => v).join("\n"), "All copied") }, "Copy all"),
      h("button", { class: "btn small ghost", onclick: () => copy(csv, "CSV copied") }, "Copy as CSV")));
  }
  if (iocs.cve?.length) loadEpss(iocs.cve, box);
}

// ---------- toolbar wiring -------------------------------------------------------
$("#unread").checked = state.unread;
$("#group").checked = state.group;
$("#unread").addEventListener("change", (e) => setUnread(e.target.checked));
$("#group").addEventListener("change", (e) => { state.group = e.target.checked; refreshList(); });
$("#source").addEventListener("change", (e) => { state.feed = e.target.value; refreshList(); });
let searchTimer;
$("#search").addEventListener("input", (e) => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => { state.q = e.target.value.trim(); refreshList(); }, 250);
});
$("#edit-lists").addEventListener("click", (e) => { e.preventDefault(); state.adminSec = "keywords"; showTab("settings"); });

$("#btn-markall").addEventListener("click", async () => {
  const unread = state.items.filter((it) => !it.read);
  if (!unread.length) return toast("Nothing unread here");
  const ids = unread.flatMap((it) => [it.id, ...it.dupes.filter(d=>!d.read).map((d) => d.id)]);
  await api("/api/articles/mark-read", { method: "POST", body: { ids, read: true } });
  await loadArticles();
  toast(`${unread.length} marked as read`, {
    label: "Undo",
    fn: async () => { await api("/api/articles/mark-read", { method: "POST", body: { ids, read: false } }); loadArticles(); },
  });
});

$("#btn-digest").addEventListener("click", async () => {
  const days = state.settings?.digest_days ?? 1;
  const md = await api("/api/digest");
  const dl = () => {
    const a = h("a", { download: `cti-digest-${new Date().toISOString().slice(0, 10)}.md` });
    a.href = URL.createObjectURL(new Blob([md], { type: "text/markdown" }));
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };
  modal(`Digest · last ${DAY_LABEL[days] || days + " days"}`, h("div", {},
    h("p", { class: "muted small" }, "Matches and KEV CVEs grouped by keyword list, ready to paste into Teams, Slack, OneNote, Obsidian or an email. Change what goes in under Settings → Alerts & digest."),
    h("div", { class: "row" },
      h("button", { class: "btn small primary", onclick: () => copy(md, "Digest copied") }, "Copy Markdown"),
      h("button", { class: "btn small", onclick: dl }, "Download .md")),
    h("pre", { class: "mono" }, md)));
});

// ---------- lookup (top bar, or the search button on iPad and iPhone) -------------
// Paste one indicator or a whole report/email/log: every indicator with its lookup links.
async function openLookup(text = "") {
  const input = h("textarea", { class: "input mono", rows: 4, placeholder: "Paste an indicator, or a whole report, email or log…\ne.g. 185.220.101[.]4, hxxps://login-micros0ft[.]com/x, CVE-2024-3400" });
  input.value = text;
  const results = h("div", { class: "lookup-results" });
  const note = h("span", { class: "muted small" });
  async function run() {
    const t = input.value.trim();
    if (!t) return;
    note.textContent = "Looking…";
    try {
      const data = await api("/api/extract", { method: "POST", body: { text: t } });
      results.replaceChildren();
      renderIocs(results, data.iocs, data.kev);
      const n = Object.values(data.iocs).reduce((a, v) => a + v.length, 0);
      note.textContent = n ? "" : "No indicators recognised.";
    } catch (e) { note.textContent = e.message; }
  }
  input.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey || !input.value.includes("\n"))) { e.preventDefault(); run(); } });
  modal("Look up indicators", h("div", { class: "lookup" },
    input,
    h("div", { class: "row" }, h("button", { class: "btn primary small", onclick: run }, "Look up"), note,
      h("span", { class: "spacer" }), h("span", { class: "muted small" }, "Defanged values are recognised. Nothing leaves this computer until you click a link.")),
    results));
  if (text) run(); else setTimeout(() => input.focus(), 0);
}
$("#btn-lookup").addEventListener("click", () => openLookup());

// ---------- refresh / status / alerts ---------------------------------------------
function setStatusBusy(busy) {
  state.fetching = busy;
  $("#status-dot").className = "sdot" + (busy ? " busy" : "");
  $("#btn-refresh").classList.toggle("spin", busy);
  $("#btn-refresh").disabled = busy;
  if (busy) $("#status-text").textContent = "Fetching feeds…";
}

async function doRefresh() {
  if (state.fetching) return;
  setStatusBusy(true);
  try {
    const r = await api("/api/refresh", { method: "POST" });
    if (r.busy) toast("Already fetching – hang on");
    else toast(`${r.new} new article${r.new === 1 ? "" : "s"} from ${r.feeds} feeds` + (r.errors.length ? ` · ${r.errors.length} feed error${r.errors.length > 1 ? "s" : ""}` : ""));
    await loadArticles();
    await loadMeta();
  } catch (e) { toast(`Refresh failed: ${e.message}`); }
  finally { setStatusBusy(false); pollStatus(); }
}
$("#btn-refresh").addEventListener("click", doRefresh);

function updateNotifyButton() {
  const b = $("#btn-notify");
  setIcon(b, state.notify ? "bell" : "bell-off");
  b.classList.toggle("on", state.notify);
  b.title = state.notify ? "Desktop alerts ON for new high-priority matches and watch alerts (click to turn off)" : "Desktop alerts off (click to turn on)";
}
$("#btn-notify").addEventListener("click", async () => {
  if (!state.notify) {
    if (!("Notification" in window)) return toast("This browser has no desktop notifications");
    const perm = await Notification.requestPermission();
    if (perm !== "granted") return toast("Notifications are blocked – allow them for this site in the browser settings");
    state.notify = true;
    toast("Desktop alerts on: new HIGH-priority matches, KEV CVEs and watch alerts");
  } else { state.notify = false; toast("Desktop alerts off"); }
  savePrefs(); updateNotifyButton();
});

let polling = false;
async function pollStatus() {
  if (polling) return;
  polling = true;
  try {
    const s = await api(`/api/status${state.cursor != null ? `?cursor=${state.cursor}` : ""}`);
    if (!state.fetching) {
      $("#status-dot").className = "sdot" + (s.refreshing ? " busy" : "");
      $("#status-text").textContent = s.refreshing ? "Fetching feeds…" : `Updated ${ago(s.last_refresh)}`;
    }
    state.version = s.version;
    $("#status-text").title = `${s.articles} articles stored · ${s.kev_count} KEV CVEs · auto-refresh every ${s.refresh_minutes} min`;
    const changed = s.last_refresh && s.last_refresh !== state.lastRefresh;
    const first = state.lastRefresh === null;
    state.lastRefresh = s.last_refresh;
    if (s.alerts?.length) {
      const fresh = s.alerts.filter((a) => !state.seenAlerts.has(a.id));
      fresh.forEach((a) => state.seenAlerts.add(a.id));
      if (fresh.length && state.notify && Notification.permission === "granted") {
        for (const a of fresh) {
          const n = new Notification(a.title, { body: `${a.source} · ${[...a.kev, ...a.lists].join(", ")}`, tag: a.id });
          n.onclick = () => { window.focus(); showTab("news"); jumpTo(a.id); };
        }
      }
      if (fresh.length) toast(`${fresh.length} new high-priority match${fresh.length > 1 ? "es" : ""}`);
    }
    setWatchUnread(s.watch_unread);
    state.sources = s.sources || [];
    setFeedProblems(s.feed_problems || []);
    renderSources();
    const wfresh = (s.watch_alerts || []).filter((a) => !state.seenAlerts.has(`w${a.event_seq}`));
    wfresh.forEach((a) => state.seenAlerts.add(`w${a.event_seq}`));
    if (wfresh.length) {
      if (state.notify && Notification.permission === "granted") {
        for (const a of wfresh) {
          const n = new Notification(a.title, { body: `Watch: ${a.watch} · ${a.source}`, tag: `w${a.id}` });
          n.onclick = () => { window.focus(); showTab("watches"); };
        }
      }
      toast(`${wfresh.length} new watch alert${wfresh.length > 1 ? "s" : ""}`);
      if (!$("#tab-watches").classList.contains("hidden")) watchesUI.show();
    }
    state.cursor = s.cursor;
    if (state.seenAlerts.size > 10000) state.seenAlerts.clear();
    const typing = ["INPUT", "TEXTAREA"].includes(document.activeElement?.tagName);
    if (changed && !first && !typing) { await loadArticles(); await loadMeta(); }
    else if (changed && first && !state.items.length) { await loadArticles(); }
    if (!s.last_refresh || s.refreshing) setTimeout(pollStatus, 5000); // a fetch is running: check again soon
  } catch {
    $("#status-dot").className = "sdot down";
    $("#status-text").textContent = "Server not reachable";
  } finally { polling = false; }
}

async function jumpTo(id) {
  let idx = state.items.findIndex((i) => i.id === id);
  if (idx < 0) {
    state.view = "all"; state.q = ""; state.category = ""; state.feed = ""; state.unread = false;
    $("#search").value = ""; $("#unread").checked = false;
    await loadArticles({ keepSelection: false });
    idx = state.items.findIndex((i) => i.id === id);
  }
  if (idx < 0) {
    const data = await api("/api/articles?aid="+encodeURIComponent(id));
    if (data.items.length) { state.items.unshift(data.items[0]); renderList(); idx=0; }
  }
  if (idx >= 0) select(idx, { scroll: true });
  else toast("That story is no longer stored");
}

function searchNews(q) {
  showTab("news");
  state.view = "all"; state.q = q; $("#search").value = q;
  if (state.days !== "0") { state.days = "0"; segPaint.days(); }
  refreshList();
}

async function loadMeta() {
  [state.lists, state.feeds] = await Promise.all([api("/api/keywords"), api("/api/feeds")]);
  renderSidebar();
}

// ---------- keyboard ------------------------------------------------------------
const SHORTCUTS = [
  ["J  /  ↓", "Next story"], ["K  /  ↑", "Previous story"], ["O  /  Enter", "Open article in a new tab"],
  ["S", "Star / unstar"], ["M", "Toggle read"], ["E", "Extract IOCs from the full article"],
  ["L", "Look up an indicator"], ["/", "Search stories"], ["U", "Unread only on / off"],
  ["P  /  N", "Sort by priority / newest"], ["R", "Fetch feeds now"], ["Shift + A", "Mark everything shown as read"],
  ["1 – 3", "News / Trends / Watches"], ["4", "Catalog (in Settings)"], [",", "Settings"], ["T", "Light / dark theme"],
  ["Esc", "Close dialog or article, leave a text field"],
];
function showHelp() {
  modal("Keyboard shortcuts", h("div", {},
    h("table", { class: "shortcuts" }, ...SHORTCUTS.map(([k, d]) => h("tr", {}, h("td", {}, h("span", { class: "kbd" }, k)), h("td", {}, d)))),
    state.version ? h("p", { class: "muted small" }, `Turmfalke ${state.version} · `,
      h("a", { href: "https://github.com/k0lj309/turmfalke/releases", target: "_blank", rel: "noopener noreferrer" }, "release notes")) : null));
}
$("#btn-help").addEventListener("click", showHelp);
$("#modal-close").addEventListener("click", closeModal);
$("#modal").addEventListener("click", (e) => { if (e.target.id === "modal") closeModal(); });

document.addEventListener("keydown", (e) => {
  const tagName = document.activeElement?.tagName;
  if (e.key === "Escape") {
    if (!$("#modal").classList.contains("hidden")) return closeModal();
    if (["INPUT", "TEXTAREA", "SELECT"].includes(tagName)) return document.activeElement.blur();
    if (state.sel >= 0) closeDetail();
    return;
  }
  if (["INPUT", "TEXTAREA", "SELECT"].includes(tagName) || e.metaKey || e.ctrlKey || e.altKey) return;
  const newsVisible = !$("#tab-news").classList.contains("hidden");
  const it = state.items[state.sel];
  const k = e.key;
  if (k === "1") return showTab("news");
  if (k === "2") return showTab("trends");
  if (k === "3") return showTab("watches");
  if (k === "4") return showTab("catalog");
  if (k === ",") return showTab("settings");
  if (k === "?") return showHelp();
  if (k === "r") return doRefresh();
  if (k === "t") return toggleTheme();
  if (k === "l") { e.preventDefault(); return openLookup(); }
  if (!newsVisible) return;
  if (k === "j" || k === "ArrowDown") { e.preventDefault(); select(Math.min(state.sel + 1, state.items.length - 1), { scroll: true }); }
  else if (k === "k" || k === "ArrowUp") { e.preventDefault(); select(Math.max(state.sel - 1, 0), { scroll: true }); }
  else if ((k === "o" || k === "Enter") && it) window.open(safeUrl(it.link), "_blank", "noopener");
  else if (k === "s" && it) toggleStar(state.sel);
  else if (k === "m" && it) setRead(state.sel, !it.read).then(() => renderActionbar(it));
  else if (k === "e" && it) extractArticleIocs(it, $("#ioc-box"));
  else if (k === "/") { e.preventDefault(); $("#search").focus(); }
  else if (k === "u") setUnread(!state.unread);
  else if (k === "p") setSeg("sort", "priority");
  else if (k === "n") setSeg("sort", "newest");
  else if (k === "A" && e.shiftKey) $("#btn-markall").click();
});

// ---------- admin ----------------------------------------------------------------------
async function loadSettingsData() {
  const r = await api("/api/settings");
  state.settings = r.settings;
  state.lookupTypes = r.lookup_types;
  applySettings();
}

function applySettings({ initial = false } = {}) {
  const st = state.settings;
  lookupConfig.disabled = new Set(st.disabled_lookups);
  lookupConfig.custom = st.custom_lookups;
  if (initial) {
    applyTheme(st.theme);
    state.view = st.start_view;
    state.days = st.start_days;
    state.sort = st.start_sort;
    state.unread = st.start_unread;
    state.group = st.group_duplicates;
    $("#unread").checked = state.unread;
    $("#group").checked = state.group;
    segPaint.days(); segPaint.sort();
  }
}

async function saveSetting(patch, { reload = false, quiet = false } = {}) {
  try {
    const r = await api("/api/settings", { method: "PATCH", body: patch });
    state.settings = r.settings;
    applySettings();
    if (!quiet) toast("Saved");
    if (reload) loadArticles();
    return true;
  } catch (e) {
    toast(e.message);
    return false;
  }
}

// field builders -------------------------------------------------------------------------
function field(label, help, control) {
  return h("div", { class: "field" },
    h("div", {}, h("div", { class: "f-label" }, label), help ? h("div", { class: "f-help" }, help) : null),
    h("div", { class: "f-ctl" }, control));
}
function fNum(key, label, help, { min, max, step = 1, suffix = "", reload = false }) {
  const input = h("input", { type: "number", min, max, step, value: state.settings[key] });
  input.addEventListener("change", async () => {
    const v = Math.max(min, Math.min(max, Number(input.value) || min));
    input.value = v;
    await saveSetting({ [key]: v }, { reload });
  });
  return field(label, help, h("label", { class: "num-input" }, input, h("span", {}, suffix)));
}
function fSeg(key, label, help, options, { reload = false, after } = {}) {
  const seg = h("div", { class: "seg" });
  const paint = () => seg.querySelectorAll("button").forEach((b) => b.classList.toggle("active", b.dataset.v === String(state.settings[key])));
  for (const [v, t] of options) {
    seg.append(h("button", { "data-v": String(v), onclick: async () => {
      if (await saveSetting({ [key]: v }, { reload })) { paint(); after?.(v); }
    } }, t));
  }
  paint();
  return field(label, help, seg);
}
function fSelect(key, label, help, options) {
  const sel = h("select", { class: "input" }, ...options.map(([v, t]) => h("option", { value: v }, t)));
  sel.value = state.settings[key];
  sel.addEventListener("change", () => saveSetting({ [key]: sel.value }));
  return field(label, help, sel);
}
function fToggle(key, label, help, { reload = false } = {}) {
  const cb = h("input", { type: "checkbox" });
  cb.checked = !!state.settings[key];
  cb.addEventListener("change", () => saveSetting({ [key]: cb.checked }, { reload }));
  return field(label, help, h("label", { class: "switch" }, cb, h("span")));
}
function fRange(key, label, help, { min, max, step, fmt, reload = false }) {
  const out = h("span", { class: "range-val" }, fmt(state.settings[key]));
  const r = h("input", { type: "range", min, max, step, value: state.settings[key] });
  r.addEventListener("input", () => { out.textContent = fmt(Number(r.value)); });
  r.addEventListener("change", () => saveSetting({ [key]: Number(r.value) }, { reload }));
  return field(label, help, [r, out]);
}

async function loadAdmin() {
  await Promise.all([loadMeta(), loadSettingsData()]);
  showAdminSec(state.adminSec);
}

function showAdminSec(sec) {
  state.adminSec = sec;
  savePrefs();
  $$("#admin-nav button").forEach((b) => b.classList.toggle("active", b.dataset.sec === sec));
  $$(".admin-sec").forEach((el) => el.classList.toggle("hidden", el.dataset.sec !== sec));
  ({ general: renderGeneral, alerts: renderAlerts, keywords: renderKeywordEditor, feeds: renderFeeds, lookups: renderLookups, phone: renderPhone, data: renderData, catalog: () => catalogUI.show() })[sec]?.();
}
$$("#admin-nav button").forEach((b) => b.addEventListener("click", () => showAdminSec(b.dataset.sec)));

function renderGeneral() {
  $("#f-fetch").replaceChildren(
    fNum("refresh_minutes", "Fetch feeds every", "How often new articles are pulled while the app is running.", { min: 5, max: 720, suffix: "min" }),
    fNum("retention_days", "Keep articles for", "Older articles are deleted. Starred ones and ones with notes are always kept.", { min: 7, max: 730, suffix: "days" }),
    fToggle("curl_fallback", "Retry blocked feeds with curl",
      "Some sites (e.g. cisa.gov) refuse automated requests with “403” but accept curl. On: feeds and the CISA KEV catalog are retried once with curl, which sidesteps the site's filter. Off: such feeds show as failing. Article pages are never retried this way."),
  );
  $("#f-start").replaceChildren(
    fSelect("start_view", "Start view", "What the News tab shows when you open the app.",
      [["all", "All articles"], ["high", "High priority"], ["matched", "Keyword matches"], ["kev", "CISA KEV"], ["starred", "Starred"]]),
    fSeg("start_days", "Time window", null, [["1", "24h"], ["3", "3d"], ["7", "7d"], ["30", "30d"]]),
    fSeg("start_sort", "Sort by", null, [["priority", "Priority"], ["newest", "Newest"]]),
    fToggle("start_unread", "Unread only", "Start with only unread stories in the list."),
  );
  $("#f-reading").replaceChildren(
    fToggle("mark_read_on_open", "Mark as read when opened", "Off: stories stay unread until you press M or “Mark read”."),
    fToggle("group_duplicates", "Group duplicate stories", "Fold the same story from several sites into one row (default for the toggle on the News tab)."),
    fRange("group_threshold", "Grouping sensitivity", "How similar two headlines must be to count as the same story. A shared CVE alone is insufficient.",
      { min: 0.3, max: 0.8, step: 0.05, reload: true, fmt: (v) => (v < 0.42 ? "Aggressive" : v < 0.62 ? "Balanced" : "Strict") + ` (${Number(v).toFixed(2)})` }),
    fNum("group_window_hours", "Grouping time window", "Only stories published this close together can be grouped.", { min: 6, max: 336, suffix: "hours", reload: true }),
  );
  $("#f-look").replaceChildren(
    fSeg("theme", "Theme", "Auto follows your system's light or dark mode. T switches it anywhere.", [["auto", "Auto"], ["dark", "Dark"], ["light", "Light"]], { after: (v) => applyTheme(v) }),
  );
}

$("#reset-settings").addEventListener("click", async () => {
  if (!confirm("Reset General, Alerts and Digest settings to their defaults? Keyword lists, feeds and your own lookups/tools stay.")) return;
  const r = await api("/api/settings/reset", { method: "POST", body: {} });
  state.settings = r.settings;
  applySettings();
  applyTheme(state.settings.theme);
  showAdminSec(state.adminSec);
  toast("Settings reset");
});

function renderAlerts() {
  const perm = "Notification" in window ? Notification.permission : "unsupported";
  const btn = h("button", { class: "btn small" + (state.notify ? "" : " primary"), onclick: async () => { $("#btn-notify").click(); setTimeout(renderAlerts, 400); } },
    state.notify ? "Turn off" : "Turn on");
  $("#f-alerts").replaceChildren(
    field("Desktop alerts in this browser", perm === "denied" ? "Blocked by the browser: allow notifications for 127.0.0.1 in the browser's site settings." : state.notify ? "On. You'll get a notification for new matches below." : "Off. Same as the bell in the top bar.", btn),
    fSeg("alert_min_priority", "Alert on keyword lists with priority", null, [[3, "High only"], [2, "High + Medium"]]),
    fToggle("alert_on_kev", "Alert on CISA KEV CVEs", "New stories that mention a CVE from the Known Exploited Vulnerabilities catalog."),
  );
  $("#f-digest").replaceChildren(
    fNum("digest_days", "Digest covers the last", null, { min: 1, max: 30, suffix: "days" }),
    fSeg("digest_min_priority", "Include keyword lists with priority", "KEV CVEs are always included.", [[3, "High"], [2, "High + Medium"], [1, "All"]]),
    field("Preview", null, h("button", { class: "btn small", onclick: () => $("#btn-digest").click() }, "Open digest")),
  );
}

function renderLookups() {
  const st = state.settings;
  $("#f-ioc").replaceChildren(
    fToggle("strict_article_domains", "Only defanged domains & URLs from articles",
      "On: “Extract IOCs” only takes domains/URLs written as evil[.]com or hxxp://, which keeps news noise out. Off: every domain on the page (more noise). The lookup (L) always takes everything you paste."),
  );
  $("#lk-builtin").replaceChildren(...builtinServices().map((svc) => {
    const on = !st.disabled_lookups.includes(svc.name);
    const cb = h("input", { type: "checkbox" });
    cb.checked = on;
    cb.addEventListener("change", async () => {
      const set = new Set(state.settings.disabled_lookups);
      cb.checked ? set.delete(svc.name) : set.add(svc.name);
      await saveSetting({ disabled_lookups: [...set] }, { quiet: true });
      renderLookups();
    });
    return h("div", { class: `lk-item${on ? "" : " off"}` },
      h("label", { class: "switch" }, cb, h("span")),
      h("div", {}, h("div", { class: "lk-name" }, svc.name), h("div", { class: "lk-types" }, svc.types.map((t) => TYPE_LABELS[t] || t).join(", "))));
  }));
  $("#lk-types").replaceChildren(h("span", { class: "muted small" }, "Show for:"),
    ...state.lookupTypes.map((t) => h("label", { class: "check" }, h("input", { type: "checkbox", name: "types", value: t }), TYPE_LABELS[t] || t)));
  $("#lk-custom").replaceChildren(...st.custom_lookups.map((c, i) => h("div", { class: "custom-row" },
    h("span", { class: "cn" }, c.name),
    h("span", { class: "muted small" }, c.types.map((t) => TYPE_LABELS[t] || t).join(", ")),
    h("span", { class: "cu" }, c.url),
    h("button", { class: "btn small ghost danger", onclick: async () => {
      await saveSetting({ custom_lookups: st.custom_lookups.filter((_, j) => j !== i) }, { quiet: true });
      toast(`Removed ${c.name}`); renderLookups();
    } }, "Remove"))));
  if (!st.custom_lookups.length) $("#lk-custom").append(h("p", { class: "muted small" }, "None yet."));
}

$("#lk-add").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target;
  const types = [...f.querySelectorAll("input[name=types]:checked")].map((x) => x.value);
  if (!types.length) return toast("Pick at least one indicator type");
  const item = { name: f.name.value.trim(), url: f.url.value.trim(), types };
  if (await saveSetting({ custom_lookups: [...state.settings.custom_lookups, item] }, { quiet: true })) {
    toast(`Added ${item.name}`); f.reset(); renderLookups();
  }
});

async function renderPhone() {
  const body = $("#phone-body");
  const r = await api("/api/remote");
  if (r.mode === "server") return renderDevices(body, r);
  const ts = r.tailscale;
  const toggle = h("input", { type: "checkbox" });
  toggle.checked = r.enabled;
  toggle.addEventListener("change", async () => {
    toggle.disabled = true;
    try { await api("/api/remote", { method: "POST", body: { enabled: toggle.checked } }); }
    catch (e) { toast(e.message); }
    renderPhone();
  });
  const tsState = !ts.installed ? "Tailscale isn't installed on this computer."
    : !ts.running ? "Tailscale is installed but not connected. Open the Tailscale app and log in."
    : `Connected as ${ts.dns || ts.ip}`;
  const steps = h("ol", { class: "steps" },
    h("li", {}, "Install ", h("strong", {}, "Tailscale"), " on your iPhone or iPad from the App Store and sign in with the same account as this computer."),
    h("li", {}, "Scan the QR code with the camera. It opens Turmfalke and signs you in. Do this once on each device."),
    h("li", {}, "In Safari tap ", h("strong", {}, "Share → Add to Home Screen"), ". The icon opens it like an app."));
  body.replaceChildren(
    h("div", { class: "card" },
      field("Allow phone access", tsState, h("label", { class: "switch" }, toggle, h("span"))),
      r.error ? h("p", { class: "login-error" }, r.error) : null,
      r.running ? h("div", { class: "phone-grid" },
        r.qr ? h("img", { class: "qr", src: r.qr, alt: "QR code that opens and signs in to Turmfalke" }) : null,
        h("div", {},
          h("div", { class: "eyebrow" }, "Address on your Tailscale network"),
          h("div", { class: "mono big" }, r.dns_url || r.url),
          r.dns_url ? h("div", { class: "mono muted small" }, r.url) : null,
          h("div", { class: "eyebrow gap" }, "Access token"),
          h("div", { class: "row" }, h("code", { class: "token" }, r.token),
            h("button", { class: "btn small ghost", onclick: () => copy(r.token, "Token copied") }, "Copy"),
            h("button", { class: "btn small ghost", onclick: () => copy(r.signin_url, "Sign-in link copied") }, "Copy sign-in link")),
          h("p", { class: "muted small" }, "Only devices signed in to your Tailscale account can reach this address, and they still need this token once. Keep it private."),
          h("button", { class: "btn small warn", onclick: async () => {
            if (!confirm("Create a new token? iPhones and iPads that are signed in now will have to sign in again.")) return;
            await api("/api/remote/token", { method: "POST" }); toast("New token created"); renderPhone();
          } }, "Sign out all devices (new token)"))) : null),
    h("div", { class: "card" }, h("h2", {}, "Set up your iPhone or iPad"), steps,
      h("p", { class: "muted small" }, "Desktop alerts stay on this computer. Every device shows the same data, and Turmfalke must be running here for them to load. On iPad the layout adapts to portrait, landscape and Split View, and keyboard shortcuts work with a hardware keyboard.")),
  );
}

// Server (homelab) mode: sign in more devices, sign everyone out.
function renderDevices(body, r) {
  body.replaceChildren(
    h("div", { class: "card" },
      h("div", { class: "phone-grid" },
        h("img", { class: "qr", src: r.qr, alt: "QR code that opens and signs in to Turmfalke" }),
        h("div", {},
          h("div", { class: "eyebrow" }, "Address"),
          h("div", { class: "mono big" }, r.url),
          h("div", { class: "eyebrow gap" }, "Access token"),
          h("div", { class: "row" }, h("code", { class: "token" }, r.token),
            h("button", { class: "btn small ghost", onclick: () => copy(r.token, "Token copied") }, icon("copy"), "Copy"),
            h("button", { class: "btn small ghost", onclick: () => copy(r.signin_url, "Sign-in link copied") }, "Copy sign-in link")),
          h("p", { class: "muted small" }, "Scan the QR code with another device to sign it in. Only devices in your Tailscale network can reach this address, and they still need this token once. Keep it private."),
          h("button", { class: "btn small warn", onclick: async () => {
            if (!confirm("Create a new token? Every device, including this one, will have to sign in again.")) return;
            const n = await api("/api/remote/token", { method: "POST" });
            location.href = `/auth?token=${encodeURIComponent(n.token)}`;  // keep this device signed in
          } }, "Sign out all devices (new token)")))),
    h("div", { class: "card" }, h("h2", {}, "Add a device"),
      h("ol", { class: "steps" },
        h("li", {}, "Install ", h("strong", {}, "Tailscale"), " on the device and sign in with your account."),
        h("li", {}, "Scan the QR code above (or open the sign-in link)."),
        h("li", {}, "On iPhone or iPad: in Safari tap ", h("strong", {}, "Share → Add to Home Screen"), ".")),
      h("p", { class: "muted small" }, "Lost the token? On the server run: docker compose exec app turmfalke --print-token --db /data/workbench.db")),
  );
}

const renderBackups = initAdmin({renderData, loadAdmin, loadArticles});

async function renderData() {
  renderBackups();
  const s = await api("/api/admin/stats");
  const mb = (s.db_bytes / 1048576).toFixed(1);
  const stat = (label, val, sub) => h("div", { class: "stat" }, h("div", { class: "s-label" }, label), h("div", { class: "s-val" }, val), h("div", { class: "s-sub" }, sub || ""));
  $("#stats").replaceChildren(
    stat("Refresh attempt", ago(s.last_attempt), "Last success "+ago(s.last_success)),
    stat("Feed health", s.healthy+" healthy", s.feed_errors+" failing · "+s.inactive+" inactive"),
    stat("Backup", ago(s.last_backup), s.integrity || "Not checked"),
    stat("Catalog conflicts", Object.keys(s.conflicts).length, Object.keys(s.conflicts).length ?
      h("button",{class:"btn small",onclick:async()=>{
        const discard = new Set();
        const choices = Object.entries(s.conflicts).map(([id, reason]) =>
          h("label",{class:"row"},h("input",{type:"checkbox", onchange:e=>{
            if (e.target.checked) discard.add(id); else discard.delete(id);
          }}),id+" · "+reason));
        modal("Review catalog conflicts",h("div",{},
          h("p",{},"Select overrides to discard. Unchecked overrides will be kept if valid. Export your configuration first to keep a copy."),
          ...choices,h("button",{class:"btn primary",onclick:async()=>{
            try {
              await api("/api/catalog/resolve",{method:"POST",body:{discard:[...discard]}});
              closeModal(); renderData(); loadArticles();
            } catch (e) { toast(e.message); }
          }},"Apply resolution")));
      }},"Review") : "None"),
    stat("Articles", s.articles, `${s.unread} unread`),
    stat("Starred", s.starred, `${s.notes} with notes`),
    stat("Feeds", s.feeds_enabled, `${s.feeds} total` + (s.feed_errors ? ` · ${s.feed_errors} failing` : "")),
    stat("Keyword lists", s.keyword_lists),
    stat("KEV catalog", s.kev, `updated ${ago(s.kev_fetched)}`),
    stat("Last fetch", ago(s.last_refresh), `every ${state.settings?.refresh_minutes ?? "?"} min`),
    stat("Oldest article", s.oldest ? ago(s.oldest) : "–", `kept ${state.settings?.retention_days ?? "?"} days`),
    stat("Database", `${mb} MB`, `${s.cached_fulltext} full texts cached`),
  );
  const action = (title, help, label, act, { danger = false, confirmText } = {}) => h("div", { class: "maint-row" },
    h("div", { class: "m-text" }, h("div", { class: "m-title" }, title), h("div", { class: "m-help" }, help)),
    h("button", { class: `btn small${danger ? " warn" : ""}`, onclick: async (e) => {
      if (confirmText && !confirm(confirmText)) return;
      e.target.disabled = true;
      try {
        if (typeof act === "function") await act();
        else toast((await api("/api/admin/action", { method: "POST", body: { action: act } })).message);
        await loadArticles(); renderData();
      } catch (err) { toast(err.message); }
      finally { e.target.disabled = false; }
    } }, label));
  $("#maint").replaceChildren(
    action("Fetch feeds now", "Same as the refresh button in the top bar.", "Fetch now", doRefresh),
    action("Reload CISA KEV catalog", "Normally refreshed every 12 hours.", "Reload KEV", "refresh_kev"),
    action("Re-download all feeds", "Ignore feed caches on the next fetch, e.g. after a feed was broken.", "Clear feed cache", "reset_feed_cache"),
    action("Clear cached article text", "Full text saved by “Extract IOCs”. Frees space; it is fetched again when needed.", "Clear", "clear_fulltext"),
    action("Compact database", "Reclaim disk space after deleting a lot.", "Compact", "vacuum"),
    action("Mark everything as read", "Across all time windows and feeds.", "Mark all read", "mark_all_read", { confirmText: "Mark every stored article as read?" }),
    action("Delete stored articles", "Removes all articles except starred ones and ones with notes. The next fetch brings current news back.", "Delete", "purge_unstarred",
      { danger: true, confirmText: "Delete all articles except starred ones and ones with notes? This cannot be undone." }),
  );
}

function renderKeywordEditor() {
  $("#kl-editor").replaceChildren(...state.lists.map(klCard));
}

function klCard(l) {
  const name = h("input", { class: "input grow name", value: l.name });
  const color = h("input", { type: "color", value: l.color, title: "Colour" });
  const prio = h("select", { class: "input" }, ...[[3, "High"], [2, "Medium"], [1, "Low"]].map(([v, t]) => h("option", { value: v }, t)));
  prio.value = l.priority;
  const enabled = h("input", { type: "checkbox" });
  enabled.checked = l.enabled;
  const terms = h("textarea", { class: "input", spellcheck: "false" });
  terms.value = l.terms.join("\n");
  const preview = h("div", { class: "preview" });
  const card = h("div", { class: `kl${l.enabled ? "" : " off"}`, style: `--c:${l.color}` },
    h("div", { class: "row" }, color, name),
    h("div", { class: "row" },
      h("label", { class: "switch" }, "Priority", prio),
      h("label", { class: "switch" }, enabled, h("span"), "Enabled"),
      h("span", { class: "spacer" }),
      h("span", { class: "muted small" }, `${l.terms.length} terms`)),
    terms,
    h("div", { class: "row" },
      h("button", { class: "btn small primary", onclick: save }, "Save"),
      h("button", { class: "btn small", onclick: test }, "Test on last 7 days"),
      h("span", { class: "spacer" }),
      h("button", { class: "btn small ghost danger", onclick: del }, "Delete")),
    preview);
  color.addEventListener("input", () => card.style.setProperty("--c", color.value));
  terms.addEventListener("keydown", (e) => { if (e.key === "s" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); save(); } });

  async function save() {
    await api(`/api/keywords/${l.id}`, { method: "PATCH", body: { name: name.value, color: color.value, priority: Number(prio.value), enabled: enabled.checked, terms: terms.value } });
    toast(`Saved “${name.value}”`);
    await loadMeta();
    renderKeywordEditor();
    loadArticles();
  }
  async function test() {
    const r = await api("/api/keywords/test", { method: "POST", body: { terms: terms.value, days: 7 } });
    preview.replaceChildren(h("div", {}, h("strong", {}, `${r.count} stories`), " in the last 7 days would match"),
      ...r.sample.map((s) => h("div", {}, "· ", s.title, h("span", { class: "muted" }, ` — ${s.source}: ${s.words.join(", ")}`))));
  }
  async function del() {
    if (!confirm(`Delete the keyword list “${l.name}”?`)) return;
    try { await api(`/api/keywords/${l.id}`, { method: "DELETE" }); }
    catch (e) { toast(e.message); return; }
    await loadMeta();
    renderKeywordEditor();
    loadArticles();
  }
  return card;
}

$("#kl-add").addEventListener("click", async () => {
  const colors = ["#f2b43d", "#e0772f", "#8e4ec6", "#5a7cf0", "#14b8a6", "#ec9a5e"];
  await api("/api/keywords", { method: "POST", body: { name: "New list", color: colors[state.lists.length % colors.length], priority: 2, terms: [] } });
  await loadMeta();
  renderKeywordEditor();
  $("#kl-editor").lastElementChild?.querySelector("input.name")?.select();
});

const FEED_ATTENTION = new Set(["broken", "empty", "quiet"]);
const FEED_STATE = { failing: "warn", broken: "err", empty: "err", quiet: "warn2", pending: "pending", off: "pending" };
function renderFeeds() {
  const cats = [...new Set(state.feeds.map((f) => f.category))].sort();
  const bad = state.feeds.filter((f) => FEED_ATTENTION.has(f.health?.state));
  $("#feed-summary").textContent = `${state.feeds.filter((f) => f.enabled).length} active · ${state.feeds.length} total` + (bad.length ? ` · ${bad.length} need${bad.length === 1 ? "s" : ""} attention` : " · all healthy");
  setFeedProblems([...bad, ...(state.sources || [])].filter((x) => FEED_ATTENTION.has((x.health || x).state))
    .map((x) => ({ name: x.name, label: (x.health || x).label })));
  renderSources();
  $("#cat-options").replaceChildren(...cats.map((c) => h("option", { value: c })));
  // feeds that need attention first, then the usual order (category, name)
  const rank = (f) => (FEED_ATTENTION.has(f.health?.state) ? 0 : f.health?.state === "failing" ? 1 : 2);
  const ordered = [...state.feeds].sort((a, b) => rank(a) - rank(b));
  $("#feed-rows").replaceChildren(...ordered.map((f) => {
    const on = h("input", { type: "checkbox" });
    on.checked = f.enabled;
    on.addEventListener("change", async () => { await api(`/api/feeds/${f.id}`, { method: "PATCH", body: { enabled: on.checked } }); await loadMeta(); loadArticles(); });
    const cat = h("input", { class: "input", value: f.category, list: "cat-options" });
    cat.addEventListener("change", async () => { await api(`/api/feeds/${f.id}`, { method: "PATCH", body: { category: cat.value } }); await loadMeta(); });
    const hl = f.health || { state: "pending", label: "Not fetched yet", detail: "" };
    const check = h("button", { class: "icon-btn tiny fh-check", title: "Fetch this feed now", "aria-label": `Fetch ${f.name} now`, onclick: async () => {
      check.disabled = true; check.classList.add("spin");
      try { await api(`/api/feeds/${f.id}/refresh`, { method: "POST" }); state.feeds = await api("/api/feeds"); renderFeeds(); }
      catch (e) { toast(e.message); check.disabled = false; check.classList.remove("spin"); }
    } }, icon("refresh"));
    return h("tr", { class: FEED_ATTENTION.has(hl.state) ? "attention" : hl.state === "failing" ? "failing" : "" },
      h("td", {}, h("label", { class: "switch" }, on, h("span"))),
      h("td", {}, ext(f.url, f.name)),
      h("td", {}, cat),
      h("td", { class: "num" }, String(f.articles), h("span", { class: "unit" }, f.articles === 1 ? " story" : " stories")),
      h("td", { title: f.last_fetch || "" }, ago(f.last_fetch)),
      h("td", { class: "feed-health", title: [hl.label, hl.detail].filter(Boolean).join("\n") },
        h("div", { class: "fh-line" }, h("span", { class: `st ${FEED_STATE[hl.state] || ""}` }, hl.label), f.enabled ? check : null),
        hl.detail ? h("div", { class: "fh-detail" }, hl.detail) : null),
      h("td", {}, h("button", { class: "btn small ghost danger", onclick: async () => {
        if (!confirm(`Remove feed “${f.name}” and its ${f.articles} stored articles?`)) return;
        await api(`/api/feeds/${f.id}`, { method: "DELETE" }); await loadMeta(); renderFeeds(); loadArticles();
      } }, "Remove")));
  }));
}

// KEV and ransomware.live: not feeds, but fetched with them and checked the same way
function renderSources() {
  $("#source-rows").replaceChildren(...(state.sources || []).map((s) => h("tr", { class: FEED_ATTENTION.has(s.state) ? "attention" : s.state === "failing" ? "failing" : "" },
    h("td", {}, s.name),
    h("td", { title: s.last_ok || "" }, s.last_ok ? ago(s.last_ok) : "–"),
    h("td", { class: "feed-health", title: [s.label, s.detail].filter(Boolean).join("\n") },
      h("div", { class: "fh-line" }, h("span", { class: `st ${FEED_STATE[s.state] || ""}` }, s.label)),
      s.detail ? h("div", { class: "fh-detail" }, s.detail) : null))));
}

$("#feed-add").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const btn = e.target.querySelector("button");
  btn.disabled = true; btn.textContent = "Adding…";
  try {
    const r = await api("/api/feeds", { method: "POST", body: Object.fromEntries(fd) });
    const err = r.result.errors?.[0];
    toast(err ? `Added, but fetching failed: ${err.error}` : `Feed added · ${r.result.new} articles`);
    e.target.reset();
    e.target.category.value = "News";
    await loadMeta(); renderFeeds(); loadArticles();
  } catch (err) { toast(err.message); }
  finally { btn.disabled = false; btn.textContent = "Add feed"; }
});

// ---------- trends -------------------------------------------------------------------
function setWatchUnread(n) { $("#tab-watch-unread").textContent = n || ""; }
function setFeedProblems(list) {
  const n = list.length ? String(list.length) : "";
  const tip = list.length ? `Sources that need attention:\n${list.map((p) => `${p.name}: ${p.label}`).join("\n")}` : "";
  for (const id of ["#tab-admin-warn", "#nav-feeds-warn"]) { $(id).textContent = n; $(id).title = tip; }
}
const catalogUI = initCatalog(id => { showTab("trends"); trendsUI.openEntity(id); }, () => loadArticles(), prefill => { showTab("watches"); watchesUI.open(prefill); });
const watchesUI = initWatches({
  openArticle: (id) => { showTab("news"); jumpTo(id); },
  openLookup: (text) => openLookup(text),
  openEntity: (id) => { showTab("trends"); trendsUI.openEntity(id); },
  categories: () => [...new Set(state.feeds.filter((f) => f.enabled).map((f) => f.category))].sort(),
  settings: () => state.settings,
  onUnread: setWatchUnread,
});
$("#btn-watch").addEventListener("click", () => watchesUI.open({ kind: "query", spec: { q: state.q || "" } }));

const trendsUI = initTrends({
  watch: (prefill) => watchesUI.open(prefill),
  openArticle: (id) => { showTab("news"); jumpTo(id); },
  searchNews,
  renderIocs: (box, iocs, kev) => renderIocs(box, iocs, kev),
  getSettings: () => state.settings,
  saveSetting,
});

// ---------- boot -------------------------------------------------------------------
updateNotifyButton();
renderDetail(null);
try {
  const r = await api("/api/settings");
  state.settings = r.settings;
  state.lookupTypes = r.lookup_types;
  state.server = !!r.server;
  if (state.server) {  // homelab/server mode: the "Phone access" section manages all devices
    const nav = $('#admin-nav button[data-sec="phone"]');
    nav.lastChild.textContent = "Devices & sign-in";
    $('.admin-sec[data-sec="phone"] .sec-title h1').textContent = "Devices & sign-in";
    $('.admin-sec[data-sec="phone"] .sec-title p').textContent = "Every device signs in once with the access token; this server is reachable only through your Tailscale network.";
  }
  applySettings({ initial: true });
} catch { /* settings unavailable: defaults stay */ }
await loadMeta();
await loadArticles({ keepSelection: false });
await pollStatus();
setInterval(pollStatus, 60_000);
