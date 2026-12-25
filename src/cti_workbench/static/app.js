import { articleRowRenderer, highlight } from "./articles.js";
import { initSettings } from "./settings.js";
import { loadEpss, renderIocs, openLookup } from "./indicators.js";
import { initCatalog } from "./catalog.js";
import { openShare } from "./sharing.js";
import { lookupLinks } from "./tools.js";

import { h, $, $$, safeUrl, ext, tag, api, ago, fmtDate, toast, copy, modal, closeModal, icon, setIcon } from "./util.js";
import { initTrends } from "./trends.js";
import { initWatches } from "./watches.js";

const isPhone = () => matchMedia("(max-width: 700px), (max-height: 500px) and (pointer: coarse)").matches;
const isCompact = () => matchMedia("(max-width: 1280px)").matches || isPhone(); // filters live in a drawer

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

// Starred and My notes ignore the time window, "Unread only" and excluded sources.
const pinnedView = () => state.view === "starred" || state.view === "notes";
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
        ? pinnedView()
          ? [h("div", { class: "big" }, state.view === "starred" ? "No starred stories" : "No notes"), "Nothing here for the chosen category, source or search."]
          : state.unread
          ? [h("div", { class: "big" }, "Nothing unread here"), h("p", {}, "Stories you've already read are hidden."),
            h("button", { class: "btn small", onclick: () => setUnread(false) }, "Show read stories")]
          : [h("div", { class: "big" }, "Nothing here"), "No stories match these filters. Try a longer time window."]
        : [h("div", { class: "big" }, "Fetching feeds…"), "The first fetch takes about 30 seconds."]));
  }
  const grouped = state.items.reduce((n, i) => n + i.dupes.length, 0);
  $("#list-count").textContent = `${state.items.length} stories` + (grouped ? ` · ${grouped} folded` : "") + (pinnedView() ? " · all time" : "");
}

function updateRow(idx) {
  const old = $(`#articles li[data-idx="${idx}"]`);
  if (old) old.replaceWith(rowFor(state.items[idx], idx));
}

// Flips one article (or folded duplicate) and every unread count it belongs to.
// The keys mirror the counts built by GET /api/articles.
function flipRead(a, read) {
  if (a.read === read) return;
  a.read = read;
  const step = read ? -1 : 1;
  const kev = a.kev.length > 0;
  const feed = state.feeds.find((f) => f.id === a.feed_id);
  const keys = [];
  // Starred and noted stories are listed whatever their age or source; only those inside the
  // current time window and sources are part of the other counts.
  const inWindow = state.days === "0" || Date.now() - new Date(a.published) <= state.days * 86400000;
  if (!pinnedView() || (inWindow && feed?.enabled && (state.feed || !excluded.has(a.feed_id)))) {
    keys.push("unread", "u:all", kev || a.matches.length ? "u:matched" : "u:unmatched", ...a.matches.map((m) => `u:${m.list_id}`));
    if (kev) keys.push("u:kev");
    if (a.tier === 3) keys.push("u:high");
  }
  if (a.starred) keys.push("u:starred");
  if (a.note) keys.push("u:notes");
  for (const k of keys) state.counts[k] = Math.max(0, (state.counts[k] || 0) + step);
  if (feed) feed.unread = Math.max(0, (feed.unread || 0) + step);
}

async function setRead(idx, read) {
  const it = state.items[idx];
  if (!it || it.read === read) return;
  const changed = [it, ...(read ? it.dupes : [])].filter((a) => a.read !== read);
  const apply = (on) => {
    changed.forEach((a) => flipRead(a, on));
    repaint(it);
  };
  apply(read);
  try {
    await api("/api/articles/mark-read", { method: "POST", body: { ids: changed.map((a) => a.id), read } });
  } catch (e) {
    if (state.items.includes(it)) apply(!read); // a reload in between already shows the saved state
    toast(`Couldn't mark as ${read ? "read" : "unread"}: ${e.message}`);
  }
}

// Redraws everything that shows this story: its row, the counts and, if open, its action bar.
function repaint(it) {
  renderSidebar();
  updateRow(state.items.indexOf(it));
  if (state.items[state.sel] === it) renderActionbar(it);
}

// Moves a story in or out of a sidebar view that depends on the story's own state.
function bumpView(key, it, step) {
  for (const k of it.read ? [key] : [key, `u:${key}`]) state.counts[k] = Math.max(0, (state.counts[k] || 0) + step);
}

async function toggleStar(idx) {
  const it = state.items[idx];
  const flip = () => {
    it.starred = !it.starred;
    bumpView("starred", it, it.starred ? 1 : -1);
    repaint(it);
  };
  flip();
  try {
    await api(`/api/articles/${it.id}`, { method: "PATCH", body: { starred: it.starred } });
  } catch (e) {
    if (state.items.includes(it)) flip();
    toast(`Couldn't save the star: ${e.message}`);
  }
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
  if (!it.read && state.settings?.mark_read_on_open !== false) setRead(idx, true);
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
    h("button", { class: "btn small ghost", onclick: () => setRead(idx, !it.read), title: "Toggle read (M)", "aria-label": it.read ? "Mark unread" : "Mark read" },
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
      if (i >= 0) {
        const it = state.items[i];
        const step = Number(!!value) - Number(!!it.note);
        it.note = value;
        if (step) { bumpView("notes", it, step); renderSidebar(); }
        updateRow(i);
      }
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
          h("button", { class: "btn small", id: "btn-iocs", onclick: () => extractArticleIocs(it, iocBox) }, "Extract from full article", h("span", { class: "kbd" }, "E")),
          h("button", { class: "btn small", id: "btn-share", onclick: () => shareStory(it) }, "Review & share…")),
        iocBox),
      h("div", { class: "section" }, h("div", { class: "section-head" }, h("h3", {}, "Notes"), saved), note),
    ),
  );
  renderActionbar(it);
  pane.scrollTop = 0;
}


const shareStory = (it) => openShare(it, { openSettings: () => { closeModal(); state.adminSec = "sharing"; showTab("settings"); },
  onSent: () => { it.in_misp = true; updateRow(state.items.indexOf(it)); } });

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
  await reloadNews();
  toast(`${unread.length} marked as read`, {
    label: "Undo",
    fn: async () => { await api("/api/articles/mark-read", { method: "POST", body: { ids, read: false } }); await reloadNews(); },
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
    // Don't reload under someone typing, but remember it: the next poll catches up.
    const typing = document.activeElement?.matches("textarea, input:not([type=checkbox], [type=radio])");
    if (changed && !first) state.reloadDue = true;
    if (state.reloadDue && !typing) { await reloadNews(); state.reloadDue = false; }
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
  // show every story that was counted: filters left over in News would hide some or all of them
  state.view = "all"; state.q = q; state.category = ""; state.feed = ""; state.unread = false;
  $("#search").value = q; $("#unread").checked = false;
  if (state.days !== "0") { state.days = "0"; segPaint.days(); }
  refreshList();
}

async function loadMeta() {
  [state.lists, state.feeds] = await Promise.all([api("/api/keywords"), api("/api/feeds")]);
  renderSidebar();
}

// The list and everything counted from it, including the numbers in the source picker.
const reloadNews = () => Promise.all([loadArticles(), loadMeta()]);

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
  else if (k === "m" && it) setRead(state.sel, !it.read);
  else if (k === "e" && it) extractArticleIocs(it, $("#ioc-box"));
  else if (k === "/") { e.preventDefault(); $("#search").focus(); }
  else if (k === "u") setUnread(!state.unread);
  else if (k === "p") setSeg("sort", "priority");
  else if (k === "n") setSeg("sort", "newest");
  else if (k === "A" && e.shiftKey) $("#btn-markall").click();
});

// ---------- settings (settings.js) -------------------------------------------------
const { loadAdmin, applySettings, saveSetting, renderSources } = initSettings({
  state, prefs, savePrefs, applyTheme, segPaint, loadArticles, loadMeta, doRefresh, setFeedProblems,
  showCatalog: () => catalogUI.show(),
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
  onRead: () => reloadNews().catch(() => {}),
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
