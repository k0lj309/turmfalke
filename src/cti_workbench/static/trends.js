// Trends tab: what's trending, entity pages, ransomware victim tracker.
import { h, $, $$, ext, safeUrl, api, ago, toast, icon } from "./util.js";

const NS = "http://www.w3.org/2000/svg";
function svg(tag, attrs = {}, ...children) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== null && v !== undefined) el.setAttribute(k, v);
  for (const c of children.flat()) if (c) el.append(c);
  return el;
}
const COLORS = ["#f2b43d", "#e0772f", "#e5484d", "#8e4ec6", "#5a7cf0", "#14b8a6", "#7a828e"];
const regionNames = typeof Intl.DisplayNames === "function" ? new Intl.DisplayNames(["en"], { type: "region" }) : null;
// Country as a small code badge (no flag emoji: they render differently on every system)
export const flag = (cc) => h("span", { class: "cc", title: countryName(cc) }, cc && /^[A-Z]{2}$/.test(cc) ? cc : "–");
export const countryName = (cc) => { try { return (cc && cc !== "??" && regionNames?.of(cc)) || "Unknown"; } catch { return cc; } };
const ORIGIN = { crime: "Cybercrime" };
const originLabel = (o) => (!o ? "" : ORIGIN[o] || countryName(o));

// one small bar per day: reads better than a line when daily counts are 0, 1 or 2
function sparkline(values, w = 72, hgt = 22) {
  const max = Math.max(1, ...values);
  const n = Math.max(1, values.length);
  const bw = w / n, gap = n > 20 ? 0.6 : 1.5;
  const g = svg("svg", { class: "spark", viewBox: `0 0 ${w} ${hgt}`, width: w, height: hgt, preserveAspectRatio: "none", "aria-hidden": "true" });
  g.append(svg("rect", { x: 0, y: hgt - 1, width: w, height: 1, class: "sb zero" }));
  values.forEach((v, i) => {
    if (!v) return;
    const bh = Math.max(4, (v / max) * hgt);
    g.append(svg("rect", { x: (i * bw + gap / 2).toFixed(2), y: (hgt - bh).toFixed(2), width: Math.max(1.5, bw - gap).toFixed(2), height: bh.toFixed(2), class: "sb" }));
  });
  return g;
}

function deltaBadge(r) {
  if (r.prev === null || r.prev === undefined) return h("span", { class: "delta none" });
  if (r.new) return h("span", { class: "delta new" }, "new");
  const d = r.count - r.prev;
  if (r.spiking) return h("span", { class: "delta up hot", title: `${r.prev} in the previous period` }, icon("arrow-up"), d);
  if (d > 0) return h("span", { class: "delta up", title: `${r.prev} in the previous period` }, icon("arrow-up"), d);
  if (d < 0) return h("span", { class: "delta down", title: `${r.prev} in the previous period` }, icon("arrow-down"), -d);
  return h("span", { class: "delta flat" }, "=");
}

function barChart(values, labels, { w = 640, hgt = 120, highlightLast = false } = {}) {
  const max = Math.max(1, ...values);
  const bw = w / values.length;
  const g = svg("svg", { class: "bars", viewBox: `0 0 ${w} ${hgt + 16}`, preserveAspectRatio: "none", role: "img" });
  values.forEach((v, i) => {
    const bh = (v / max) * hgt;
    const r = svg("rect", { x: (i * bw + 1).toFixed(1), y: (hgt - bh).toFixed(1), width: Math.max(1, bw - 2).toFixed(1), height: Math.max(v ? 2 : 0, bh).toFixed(1), class: "bar" + (highlightLast && i === values.length - 1 ? " last" : ""), rx: 2 });
    r.append(svg("title", {}, document.createTextNode(`${labels[i]}: ${v}`)));
    g.append(r);
  });
  g.append(svg("rect", { x: 0, y: hgt, width: w, height: 1, class: "baseline" }));
  if (!labels.length) return g;
  // date labels as HTML: text inside a stretched SVG would be distorted
  const fmt = (d) => { const t = new Date(`${d}T12:00:00`); return isNaN(t) ? d : t.toLocaleDateString(undefined, { day: "numeric", month: "short" }); };
  const mid = Math.floor(labels.length / 2);
  return h("div", { class: "bars-wrap" }, g,
    h("div", { class: "bars-axis" }, h("span", {}, fmt(labels[0])), h("span", {}, fmt(labels[mid])), h("span", {}, highlightLast ? "today" : fmt(labels.at(-1)))));
}

export function initTrends(deps) {
  const { openArticle, onRead, searchNews, renderIocs, getSettings, saveSetting, watch } = deps;
  const local = JSON.parse(localStorage.getItem("ctiwb-trends") || "{}");
  const st = { mode: local.mode || "mentions", view: local.view || "lists", days: local.days || 7, rDays: local.rDays || 90, allCountries: local.allCountries ?? false, group: "", entity: null };
  const save = () => localStorage.setItem("ctiwb-trends", JSON.stringify({ mode: st.mode, view: st.view, days: st.days, rDays: st.rDays, allCountries: st.allCountries }));

  // ----- mode switch -----
  const modeSeg = $("#tr-mode");
  const paintMode = () => modeSeg.querySelectorAll("button").forEach((b) => b.classList.toggle("active", b.dataset.v === st.mode));
  modeSeg.addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    st.mode = b.dataset.v; save(); paintMode(); show();
  });

  // ----- entity search -----
  let entityList = [];
  const refreshEntities = () => api("/api/entities").then((list) => {
    entityList = list;
    $("#tr-entities").replaceChildren(...list.flatMap((e) => [e.name, ...e.aliases].map((n) => h("option", { value: n }, e.name !== n ? e.name : null))));
  }).catch(() => {});
  $("#tr-search").addEventListener("change", (e) => {
    const q = e.target.value.trim().toLowerCase();
    const hit = entityList.find((x) => x.name.toLowerCase() === q || x.aliases.some((a) => a.toLowerCase() === q));
    if (hit) { openEntity(hit.id); e.target.value = ""; }
    else if (q) toast("Not in the catalog. Try the News search instead.");
  });

  function show() {
    refreshEntities();
    paintMode();
    $("#tr-mentions").classList.toggle("hidden", st.mode !== "mentions");
    $("#tr-ransom").classList.toggle("hidden", st.mode !== "ransomware");
    (st.mode === "mentions" ? loadMentions : loadRansom)().catch((e) => toast(`Loading failed: ${e.message}`));
  }

  // ----- what's trending -----
  async function loadMentions() {
    const box = $("#tr-mentions");
    if (!box.childElementCount) box.append(h("div", { class: "empty-state" }, "Loading…"));
    const d = await api(`/api/trends?days=${st.days}&collection=${encodeURIComponent(st.collection || "")}`);
    const period = h("div", { class: "seg" }, ...[[7, "7 days"], [14, "14 days"], [30, "30 days"], [90, "90 days"]].map(([v, t]) =>
      h("button", { class: st.days === v ? "active" : "", onclick: () => { st.days = v; save(); loadMentions(); if (st.entity) openEntity(st.entity, true); } }, t)));
    const view = h("div", { class: "seg", title: "Lists per type, or one heatmap of the most named" }, ...[["lists", "Lists"], ["heatmap", "Heatmap"]].map(([v, t]) =>
      h("button", { class: st.view === v ? "active" : "", onclick: () => { st.view = v; save(); loadMentions(); } }, t)));
    const row = (r, onclick) => h("li", { class: "trow", onclick },
      h("div", { class: "tname-wrap" },
        h("div", { class: "tname" + (r.type === "cve" ? " cve" : "") }, h("span", { title: r.name }, r.name), r.origin && r.origin !== "crime" ? flag(r.origin) : null,
          r.kev ? h("span", { class: "tag solid-kev" }, "KEV") : null),
        h("div", {class:"tsub"}, r.sources.join(", ")),
        r.label || r.epss ? h("div", { class: "tsub" }, epssTag(r.epss),
          r.label ? h("span", { title: r.kev_name || (r.label_from === "news" ? "Product named most often alongside it in the stories" : "") }, r.label) : null) : null),
      sparkline(r.spark),
      h("div", { class: "tcount" }, r.count),
      deltaBadge(r));
    const card = (title, items, onclick, empty) => h("section", { class: "card tcard" },
      h("div", { class: "card-head" }, h("h2", {}, title), h("span", { class: "spacer" }),
        items.length ? h("span", { class: "tcol-hint" }, "daily · total") : null),
      items.length ? h("ul", { class: "tlist" }, ...items.map((r) => row(r, () => onclick(r)))) : h("p", { class: "muted small" }, empty));
    box.replaceChildren(...[
      h("div", { class: "trend-bar" },
        h("div", {}, h("div", { class: "eyebrow" }, `${d.comparable ? `Last ${st.days} days vs the ${st.days} before` : `Last ${st.days} days`} · ${d.articles} stories`),
          h("div", { class: "muted small", title: `${entityList.length || "~170"} known actors, malware, ransomware groups and vendors, with their aliases. A name counts at most ${d.per_source_cap} stories per source, so one chatty source can't dominate.` },
            `History from ${d.history_start?.slice(0,10) || "—"} · at most ${d.per_source_cap} per source`,
            d.comparable || !d.history_start ? "" : d.needs_retention
              ? ` · trend badges need articles kept ${d.needs_retention} days (Settings → General)`
              : ` · trend badges from ${new Date(d.comparable_from).toLocaleDateString(undefined, { day: "numeric", month: "short" })}`)),
        h("span", { class: "spacer" }), h("select", {class:"input", "aria-label":"Collection", onchange:e=>{ st.collection=e.target.value; loadMentions(); }},
          h("option", {value:""}, "All collections"), ...d.collections.map(n=>h("option",{selected:n===st.collection},n))), view, period),
      d.movers.length ? h("div", { class: "movers" }, h("span", { class: "eyebrow" }, "Spiking"),
        ...d.movers.map((m) => h("button", { class: "mover", onclick: () => openEntity(m.id) }, m.name, h("b", {}, m.prev, icon("arrow-right"), m.count)))) : null,
      st.view === "heatmap" ? heatmap(d) : h("div", { class: "tgrid masonry" + (d.comparable ? "" : " no-delta") },
        ...d.groups.map((g) => card(g.label, g.items, (r) => openEntity(r.id), "No mentions in this period.")),
        card("CVEs", d.cves, (r) => searchNews(r.id), "No CVEs mentioned.")),
    ].filter(Boolean));
  }

  // EPSS: the chance the CVE is exploited in the next 30 days (FIRST.org)
  function epssTag(e) {
    if (!e) return null;
    const pct = e.score * 100;
    const txt = pct < 1 ? "<1%" : pct >= 99.5 ? ">99%" : `${Math.round(pct)}%`;
    return h("span", { class: "tag epss" + (e.score >= 0.1 ? " hot" : ""),
      title: `EPSS ${pct.toFixed(1)}%: estimated chance of exploitation in the next 30 days (higher than ${Math.round(e.percentile * 100)}% of all CVEs)` }, `EPSS ${txt}`);
  }

  // One grid: the most-named actors, malware and vendors × days. Darker = more stories that day.
  function heatmap(d) {
    const TOP = 18;
    const typeLabel = { actor: "Actor", malware: "Malware", ransomware: "Ransomware", product: "Vendor" };
    const items = d.groups.flatMap((g) => g.items).sort((a, b) => b.count - a.count).slice(0, TOP);
    if (!items.length) return h("div", { class: "card" }, h("p", { class: "muted small" }, "No mentions in this period."));
    const days = d.spark_days, n = days.length;
    const max = Math.max(1, ...items.flatMap((r) => r.spark));
    const level = (v) => (v ? Math.max(0.12, Math.sqrt(v / max)) : 0);   // sqrt: quiet days stay visible next to big ones
    const fmt = (iso, o) => new Date(iso + "T12:00:00").toLocaleDateString(undefined, o);
    const narrow = matchMedia("(max-width: 700px)").matches;
    const step = Math.ceil(n / (narrow ? 4 : 8));
    const grid = `grid-template-columns: var(--hm-name) repeat(${n}, minmax(0, 1fr)) 40px`;
    const head = h("div", { class: "hm-row hm-head", style: grid }, h("span"),
      ...days.map((day, i) => h("span", { class: "hm-day" }, (n - 1 - i) % step === 0 ? fmt(day, narrow ? { day: "numeric" } : { day: "numeric", month: "short" }) : "")),
      h("span", { class: "hm-total" }, "total"));
    const rows = items.map((r) => h("button", { class: "hm-row", style: grid, onclick: () => openEntity(r.id), title: `${r.name}: open profile` },
      h("span", { class: "hm-name" }, h("span", {}, r.name), h("small", {}, typeLabel[r.type] || "")),
      ...r.spark.map((v, i) => h("span", { class: "hm-cell" + (v ? "" : " zero"), style: `--v:${level(v).toFixed(2)}`,
        title: `${r.name} · ${fmt(days[i], { weekday: "short", day: "numeric", month: "short" })}: ${v} ${v === 1 ? "story" : "stories"}` })),
      h("span", { class: "hm-total" }, r.count)));
    const legend = h("div", { class: "hm-legend muted small" }, "Stories per day: fewer",
      ...[0.15, 0.4, 0.65, 1].map((v) => h("span", { class: "hm-cell", style: `--v:${v}` })), "more",
      h("span", { class: "spacer" }), `Top ${items.length} by stories in ${st.days} days · click a row for the profile`);
    return h("section", { class: "card heatmap" }, head, ...rows, legend);
  }

  // ----- entity page -----
  async function openEntity(id, { keepScroll = false } = {}) {
    st.entity = id;
    const panel = $("#entity-panel");
    panel.classList.remove("hidden");
    $("#tab-trends").classList.add("with-panel");
    if (!keepScroll) panel.replaceChildren(h("div", { class: "empty-state" }, "Loading…"));
    if (history.state?.entity !== id) history.pushState({ ...history.state, entity: id }, "");
    try {
      const page = await api(`/api/entities/${encodeURIComponent(id)}?days=${Math.max(30, st.days || 30)}`);
      if (st.entity === id) renderEntity(page);
    }
    catch (e) { panel.replaceChildren(h("div", { class: "empty-state" }, `Failed: ${e.message}`)); }
  }
  function closeEntity() {
    st.entity = null;
    $("#entity-panel").classList.add("hidden");
    $("#tab-trends").classList.remove("with-panel");
  }
  window.addEventListener("popstate", () => { if (st.entity && history.state?.entity !== st.entity) closeEntity(); });
  // On iPad and smaller the profile slides over the page: tapping beside it closes it.
  $("#tab-trends .trends-main").addEventListener("click", (e) => {
    if (!st.entity || !matchMedia("(max-width: 1280px)").matches) return;
    e.preventDefault(); e.stopPropagation();
    history.back();
  }, true);

  const markRead = (id) => api("/api/articles/mark-read", { method: "POST", body: { ids: [id], read: true } }).then(onRead).catch(() => {});

  // Sources first: the stories that mention this name, newest first (8 shown, rest on demand).
  function sourcesSection(p) {
    const SHOW = 8;
    const row = (a) => h("li", {},
      h("span", { class: "src" }, a.source),
      // the title opens the original story right away; the arrow shows it in News (why it matched, indicators, notes)
      h("a", { href: safeUrl(a.link), target: "_blank", rel: "noopener noreferrer", onclick: () => markRead(a.id) }, a.title),
      h("span", { class: "when" },  // the time and its icons stay together at the end of the line
        h("span", { class: "muted" }, ` · ${ago(a.published)}`),
        a.has_text ? h("span", { class: "muted has-text", title: "Full text read" }, icon("file")) : null,
        h("button", { class: "icon-btn tiny story-in-news", title: "Show in News: why it matched, indicators, notes", "aria-label": `Show “${a.title}” in News`,
          onclick: () => openArticle(a.id) }, icon("arrow-right"))));
    const list = h("ul", { class: "dupes" }, ...p.articles.slice(0, SHOW).map(row));
    const more = p.articles.length > SHOW
      ? h("button", { class: "btn small ghost", onclick: () => { list.append(...p.articles.slice(SHOW).map(row)); more.remove(); } },
          `Show all ${p.articles.length}`, icon("chevron-down"))
      : null;
    return h("div", { class: "section" }, h("h3", {}, `Sources · ${p.total} ${p.total === 1 ? "story" : "stories"}`),
      p.articles.length ? list : h("p", { class: "muted small" }, `No stories in the last ${p.days} days.`), more);
  }

  function renderEntity(p) {
    const e = p.entity;
    const panel = $("#entity-panel");
    const collectBtn = h("button", { class: "btn small primary", onclick: async () => {
      collectBtn.disabled = true; collectBtn.textContent = "Reading reports…";
      try {
        const r = await api(`/api/entities/${encodeURIComponent(e.id)}/collect?days=${Math.max(30, st.days || 30)}`, { method: "POST" });
        toast(`Read ${r.collected} report${r.collected === 1 ? "" : "s"}` + (r.collect_failed ? ` · ${r.collect_failed} couldn't be loaded` : ""));
        if (st.entity === e.id) renderEntity(r);
      } catch (err) { toast(err.message); collectBtn.disabled = false; }
    } }, `Read ${Math.min(8, p.reports_unscanned)} more report${p.reports_unscanned === 1 ? "" : "s"}`);

    const iocBox = h("div");
    if (Object.keys(p.iocs).length) renderIocs(iocBox, p.iocs, {});

    const v = p.victims;
    panel.replaceChildren(
      h("div", { class: "actionbar" },
        h("button", { class: "btn small ghost", onclick: () => history.back() }, icon("arrow-left"), "Back"),
        h("span", { class: "spacer" }),
        h("button", { class: "btn small", title: "Alerts for new stories naming it", onclick: () => watch({ kind: "entity", name: e.name, spec: { entity: e.id } }) }, icon("bell"), "Watch"),
        ...e.links.map(([n, u]) => ext(u, [n, icon("external")], "btn small ghost")),
        h("button", { class: "icon-btn", title: "Close", "aria-label": "Close", onclick: () => history.back() }, icon("x"))),
      h("div", { class: "detail-body" },
        h("div", { class: "eyebrow" }, e.type_label, e.origin ? [h("span", { class: "sep" }, "·"), originLabel(e.origin)] : null, e.mitre ? [h("span", { class: "sep" }, "·"), e.mitre] : null),
        h("h1", {}, e.name),
        e.aliases.length ? h("div", { class: "aliases" }, h("span", { class: "muted small" }, "Also known as"), ...e.aliases.map((a) => h("span", { class: "tag outline" }, a))) : null,
        h("div", { class: "mini-kpis" },
          h("div", {}, h("div", { class: "k-val" }, p.total), h("div", { class: "k-sub" }, `stories in ${p.days} days`)),
          h("div", {}, h("div", { class: "k-val" }, p.timeline.slice(-7).reduce((a, x) => a + x.count, 0)), h("div", { class: "k-sub" }, "in the last 7 days")),
          v ? h("div", {}, h("div", { class: "k-val" }, v.total), h("div", { class: "k-sub" }, `leak-site victims, ${v.days} days`)) : null),
        sourcesSection(p),
        h("div", { class: "section" }, h("h3", {}, "Mentions per day"), barChart(p.timeline.map((x) => x.count), p.timeline.map((x) => x.date), { hgt: 70, highlightLast: true })),
        v && v.total ? h("div", { class: "section" },
          h("h3", {}, `Victims on leak sites · ${v.total}`),
          h("div", {}, h("div", { class: "eyebrow" }, "Countries"), ...v.by_country.map((c) => hbar(countryName(c.country), c.count, v.by_country[0].count))),
          h("ul", { class: "victims compact" }, ...v.recent.slice(0, 10).map(victimRow))) : null,
        p.co_mentions.length ? h("details", { class: "section" }, h("summary", {}, "Often mentioned together"),
          h("div", { class: "chips" }, ...p.co_mentions.map((c) => h("button", { class: "chip", onclick: () => openEntity(c.id) }, `${c.name} · ${c.count}`)))) : null,
        h("div", { class: "section" },
          h("div", { class: "section-head" }, h("h3", {}, "Techniques & indicators from reports"), p.reports_unscanned ? collectBtn : null),
          h("p", { class: "muted small" }, p.reports_scanned
            ? `From the full text of ${p.reports_scanned} report${p.reports_scanned === 1 ? "" : "s"} already read.` + (p.reports_unscanned ? ` ${p.reports_unscanned} not read yet.` : "")
            : "No full reports read yet. Click the button to read the most recent ones (research and CERT posts first)."),
          p.techniques.length ? h("div", { class: "chips ttp" }, ...p.techniques.map((t) =>
            ext(`https://attack.mitre.org/techniques/${t.id.replace(".", "/")}/`, `${t.id} · ${t.count}`, "chip"))) : null,
          iocBox),
      ),
    );
  }

  const hbar = (label, n, max) => h("div", { class: "hbar" },
    h("span", { class: "hb-label", title: label }, label),
    h("span", { class: "hb-track" }, h("span", { class: "hb-fill", style: `width:${Math.max(3, (n / max) * 100)}%` })),
    h("span", { class: "hb-n" }, n));

  const victimRow = (r) => h("li", {},
    h("span", { class: "v-date" }, new Date(r.discovered).toLocaleDateString(undefined, { day: "2-digit", month: "short" })),
    h("span", { class: "v-name" }, r.url ? ext(r.url, r.victim) : r.victim, r.domain && r.domain !== r.victim ? h("span", { class: "muted" }, ` · ${r.domain}`) : null),
    h("span", { class: "v-meta" }, flag(r.country), r.sector ? h("span", { class: "muted" }, r.sector) : null),
    h("span", { class: "tag outline" }, r.grp));

  // ----- ransomware tracker -----
  async function loadRansom() {
    const box = $("#tr-ransom");
    if (!box.childElementCount) box.append(h("div", { class: "empty-state" }, "Loading…"));
    const settings = getSettings();
    const my = settings?.ransom_countries || [];
    const countries = st.allCountries ? [] : my;
    const q = new URLSearchParams({ days: st.rDays, countries: countries.join(","), group: st.group });
    const d = await api(`/api/ransomware?${q}`);

    const delta = d.comparable ? d.total - d.prev_total : 0;
    const pct = d.comparable && d.prev_total ? Math.round((delta / d.prev_total) * 100) : null;
    const since = (iso) => new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
    const periodSeg = h("div", { class: "seg" }, ...[[30, "30d"], [90, "90d"], [180, "180d"], [365, "1y"]].map(([v, t]) =>
      h("button", { class: st.rDays === v ? "active" : "", onclick: () => { st.rDays = v; save(); loadRansom(); } }, t)));

    // country chips: my countries + toggle all + add
    const addSel = h("select", { class: "input" }, h("option", { value: "" }, "+ Add country"),
      ...d.countries_all.filter((c) => !my.includes(c)).map((c) => h("option", { value: c }, `${countryName(c)} (${c})`)));
    addSel.addEventListener("change", async () => {
      if (!addSel.value) return;
      await saveSetting({ ransom_countries: [...my, addSel.value] }, { quiet: true });
      st.allCountries = false; save(); loadRansom();
    });
    const chips = h("div", { class: "chips" },
      h("button", { class: "chip" + (st.allCountries ? " active" : ""), onclick: () => { st.allCountries = true; save(); loadRansom(); } }, icon("globe"), "All countries"),
      h("button", { class: "chip" + (!st.allCountries ? " active" : ""), onclick: () => { st.allCountries = false; save(); loadRansom(); } },
        my.length ? `My countries: ${my.join(", ")}` : "My countries (none yet)"),
      ...(!st.allCountries ? my.map((c) => h("span", { class: "tag outline removable" }, countryName(c),
        h("button", { title: "Remove", "aria-label": `Remove ${countryName(c)}`, onclick: async () => { await saveSetting({ ransom_countries: my.filter((x) => x !== c) }, { quiet: true }); loadRansom(); } }, icon("x")))) : []),
      addSel);
    const groupNote = st.group ? h("span", { class: "tag removable" }, `Group: ${st.group}`, h("button", { title: "Clear", "aria-label": "Clear group filter", onclick: () => { st.group = ""; loadRansom(); } }, icon("x"))) : null;

    // stacked weekly chart
    const chart = stacked(d.weekly, d.chart_groups);
    const legend = h("div", { class: "legend" }, ...d.chart_groups.map((g, i) => h("span", {}, h("span", { class: "k-dot", style: `background:${COLORS[i % COLORS.length]}` }), g)));

    const maxG = d.top_groups[0]?.count || 1;
    const showCountries = (st.allCountries || countries.length !== 1) && d.top_countries.length > 0;
    box.replaceChildren(...[
      h("div", { class: "trend-bar wrap" }, chips, h("span", { class: "spacer" }), periodSeg,
        h("button", { class: "btn small", title: "Alerts for new victims with these filters", onclick: () => watch({
          kind: "ransom", spec: { countries: countries, groups: st.group ? [st.group] : [] } }) }, icon("bell"), "Watch")),
      groupNote ? h("div", { class: "row" }, groupNote) : null,
      h("div", { class: "kpis static" },
        kpi("Victims", d.total, `in ${st.rDays} days${countries.length ? ` · ${countries.join(", ")}` : " · worldwide"}`),
        d.comparable
          ? kpi("Change", pct === null ? "–" : `${delta >= 0 ? "+" : ""}${pct}%`, `vs ${d.prev_total} the ${st.rDays} days before`, delta > 0 ? "crit" : "")
          : kpi("Change", "–", `history starts ${since(d.covered_from)}, too short to compare`),
        kpi("Most active", d.top_groups[0]?.group || "–", d.top_groups[0] ? `${d.top_groups[0].count} victims` : "", "hot"),
        kpi("Active groups", d.groups_active, `with victims in ${st.rDays} days`)),
      h("section", { class: "card" }, h("div", { class: "card-head" }, h("h2", {}, "Victims per week"), h("span", { class: "spacer" }), legend), chart),
      h("div", { class: showCountries ? "tgrid two" : "" },
        h("section", { class: "card" }, h("div", { class: "card-head" }, h("h2", {}, "Groups")),
          h("ul", { class: "tlist" }, ...d.top_groups.map((g) => h("li", { class: "trow", onclick: () => { st.group = g.group; loadRansom(); } },
            h("div", { class: "tname" }, h("span", { title: g.group }, g.group),
              g.entity ? h("button", { class: "icon-btn tiny", title: `Open the ${g.group} profile`, "aria-label": `${g.group} profile`, onclick: (ev) => { ev.stopPropagation(); openEntity(g.entity); } }, icon("chevron-right")) : null),
            h("span", { class: "hb-track wide" }, h("span", { class: "hb-fill", style: `width:${(g.count / maxG) * 100}%` })),
            h("div", { class: "tcount" }, g.count),
            deltaBadge({ count: g.count, prev: g.prev, new: g.prev === 0 && g.count >= 2, spiking: g.prev !== null && g.count >= 3 && g.count >= 2 * g.prev + 1 }))))),
        showCountries ? h("section", { class: "card" }, h("div", { class: "card-head" }, h("h2", {}, "Countries")),
          ...d.top_countries.map((c) => hbar(countryName(c.country), c.count, d.top_countries[0].count))) : null),
      h("section", { class: "card" }, h("div", { class: "card-head" }, h("h2", {}, `Latest victims · ${d.recent.length}${d.total > d.recent.length ? ` of ${d.total}` : ""}`), h("span", { class: "spacer" }),
        d.source && ["failing", "broken"].includes(d.source.state)
          ? h("span", { class: "st err", title: d.source.detail }, `ransomware.live: ${d.source.label.toLowerCase()} (${d.source.detail}) · last update ${ago(d.fetched)}`)
          : h("span", { class: "muted small" }, `Source: ransomware.live · updated ${ago(d.fetched)} · ${d.stored} stored`)),
        d.recent.length ? h("ul", { class: "victims" }, ...d.recent.map(victimRow)) : h("p", { class: "muted small" }, "No victims with these filters.")),
    ].filter(Boolean));
  }

  const kpi = (label, val, sub, cls = "") => h("div", { class: `kpi ${cls}` }, h("div", { class: "k-label" }, label), h("div", { class: "k-val" }, val), h("div", { class: "k-sub" }, sub));

  function stacked(weekly, groups) {
    const w = 900, hgt = 200, n = weekly.length;
    const totals = weekly.map((x) => Object.values(x.counts).reduce((a, b) => a + b, 0));
    const max = Math.max(1, ...totals);
    const nice = max <= 4 ? Math.max(2, max + (max % 2)) : Math.ceil(max / (max > 40 ? 20 : 10)) * (max > 40 ? 20 : 10);
    const bw = w / Math.max(1, n);
    const root = svg("svg", { class: "bars stacked", viewBox: `0 0 ${w} ${hgt}`, preserveAspectRatio: "none", role: "img" });
    [0.5, 1].forEach((f) => root.append(svg("rect", { x: 0, y: (hgt - f * hgt).toFixed(1), width: w, height: 1, class: "gridline" })));
    weekly.forEach((wk, i) => {
      let y = hgt;
      const bar = svg("g", {});
      groups.forEach((g, gi) => {
        const v = wk.counts[g] || 0;
        if (!v) return;
        const bh = (v / nice) * hgt;
        y -= bh;
        const r = svg("rect", { x: (i * bw + bw * 0.14).toFixed(1), y: y.toFixed(1), width: (bw * 0.72).toFixed(1), height: Math.max(0, bh - 1).toFixed(1), fill: COLORS[gi % COLORS.length] });
        r.append(svg("title", {}, document.createTextNode(`Week of ${wk.week}: ${g} ${v} (total ${totals[i]})`)));
        bar.append(r);
      });
      root.append(bar);
    });
    root.append(svg("rect", { x: 0, y: hgt - 1, width: w, height: 1, class: "baseline" }));
    const every = Math.ceil(n / 8);
    const fmt = (d) => new Date(d).toLocaleDateString(undefined, { day: "numeric", month: "short" });
    return h("div", { class: "stack-wrap" },
      h("div", { class: "stack-y" }, h("span", {}, nice), h("span", {}, Math.round(nice / 2)), h("span", {}, "0")),
      h("div", { class: "stack-plot" }, root,
        h("div", { class: "stack-x", style: `grid-template-columns: repeat(${n}, 1fr)` },
          ...weekly.map((wk, i) => h("span", {}, (n - 1 - i) % every === 0 ? fmt(wk.week) : "")))));
  }

  paintMode();
  return { show, openEntity, closeEntity };
}
