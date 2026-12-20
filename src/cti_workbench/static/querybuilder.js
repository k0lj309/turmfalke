// Query builder: a watch made of rows of building blocks.
// Inside a row any block may match (OR); every "any" row must match (AND); "not" rows must not match.
import { h, icon } from "./util.js";

export const TYPE_NAMES = { actor: "threat actor", malware: "malware family", ransomware: "ransomware group", product: "vendor or product" };
const TYPE_LABEL = { actor: "Threat actor", malware: "Malware", ransomware: "Ransomware", product: "Vendor" };
const MAX_ROWS = 8, MAX_ITEMS = 40;
const WHERE = [["title", "Headline"], ["summary", "Headline + summary"], ["full", "Full story"]];

// Plain-language label of one block, e.g. "APT28", "any ransomware group", "“zero-day”".
export function itemLabel(it, ctx) {
  if (it.t === "entity") return ctx.ents.find((e) => e.id === it.id)?.name || it.id;
  if (it.t === "type") return `any ${TYPE_NAMES[it.type]}`;
  if (it.t === "cve") return it.kev ? "a CISA KEV CVE" : "any CVE";
  if (it.t === "word") return `“${it.q}”`;
  if (it.t === "collection") return "Collection · " + it.name;
  if (it.t === "list") return `list ${ctx.lists.find((l) => l.id === it.id)?.name || "?"}`;
  return "?";
}

// "Stories naming APT28 or Akira, and a CISA KEV CVE, but not “webinar”"
export function sentence(spec, ctx) {
  const rows = (spec.rows || []).filter((r) => r.items.length);
  const join = (r) => {
    const words = r.items.map(it => itemLabel(it, ctx)).join(" or ");
    return spec.groups && r.items.length > 1 ? "(" + words + ")" : words;
  };
  const any = spec.groups
    ? spec.groups.filter(g => g.length).map(g => "(" + g.map(join).join(" AND ") + ")")
    : rows.filter((r) => r.op === "any").map(join);
  const not = rows.filter((r) => r.op === "not").map(join);
  if (!any.length) return "";
  let s = `Stories naming ${any.join(spec.groups ? " OR " : ", and ")}`;
  if (not.length) s += `, but not ${not.join(" or ")}`;
  return s;
}

export function queryBuilder({ spec = {}, ents, lists, collections = [], categories, onChange }) {
  const ctx = { ents, lists };
  const flat = spec.rows || [];
  const groups = structuredClone(spec.groups || [flat.filter(r => r.op === "any")]);
  const excluded = structuredClone(flat.filter(r => r.op === "not"));
  const blank = () => ({ op: "any", items: [] });
  if (!groups[0].length) groups[0].push(blank());
  const rows = () => [...groups.flat(), ...excluded];
  let where = spec.where || "summary";
  const cats = new Set(spec.categories || []);
  const changed = () => onChange?.();

  const box = h("div", { class: "qb" });
  const rowsBox = h("div", { class: "qb-rows" });

  // suggestions for the picker
  const QUICK = [
    ...[...new Set([...collections, ...ents.flatMap(e => e.collections || [])])].sort().map(name => ({ t: "collection", name })),
    { t: "type", type: "actor" }, { t: "type", type: "ransomware" }, { t: "type", type: "malware" }, { t: "type", type: "product" },
    { t: "cve", kev: true }, { t: "cve", kev: false },
  ];
  function suggestions(q) {
    const s = q.trim().toLowerCase();
    if (!s) return [...QUICK.map((it) => ({ it, hint: it.t === "collection" ? "Collection" : "Any" })), ...lists.map((l) => ({ it: { t: "list", id: l.id }, hint: `${l.terms.length} terms`, color: l.color }))];
    const out = [];
    const exact = [], part = [];
    for (const e of ents) {
      const names = [e.name, ...e.aliases];
      const hitName = names.find((n) => n.toLowerCase() === s) || names.find((n) => n.toLowerCase().startsWith(s)) || names.find((n) => n.toLowerCase().includes(s));
      if (!hitName) continue;
      const row = { it: { t: "entity", id: e.id }, hint: (e.enabled === false ? "Disabled · " : "") + TYPE_LABEL[e.type] + (hitName !== e.name ? ` · alias ${hitName}` : ""), type: e.type };
      (names.some((n) => n.toLowerCase() === s) ? exact : part).push(row);
    }
    out.push(...exact);
    out.push({ it: { t: "word", q: q.trim() }, hint: "Word or phrase" });
    out.push(...part.slice(0, 8));
    for (const it of QUICK) if (itemLabel(it, ctx).toLowerCase().includes(s)) out.push({ it, hint: it.t === "collection" ? "Collection" : "Any" });
    for (const l of lists) if (l.name.toLowerCase().includes(s)) out.push({ it: { t: "list", id: l.id }, hint: `${l.terms.length} terms`, color: l.color });
    return out.slice(0, 12);
  }

  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  function chip(it, onRemove) {
    const label = it.t === "entity" ? itemLabel(it, ctx) : it.t === "type" ? `Any ${TYPE_NAMES[it.type]}` : it.t === "cve" ? (it.kev ? "CISA KEV CVE" : "Any CVE") : it.t === "list" ? itemLabel(it, ctx).replace(/^list /, "List: ") : itemLabel(it, ctx);
    const type = it.t === "entity" ? ents.find((e) => e.id === it.id)?.type : null;
    const color = it.t === "list" ? lists.find((l) => l.id === it.id)?.color : null;
    return h("span", { class: `qb-chip qb-${it.t}` + (type ? ` ent-${type}` : "") },
      color ? h("span", { class: "qb-dot", style: `background:${color}` }) : null,
      it.t === "type" || it.t === "cve" ? icon(it.t === "cve" ? "shield" : "scope") : null,
      label,
      h("button", { type: "button", class: "qb-x", title: "Remove", "aria-label": `Remove ${label}`, onclick: onRemove }, icon("x")));
  }

  function picker(row) {
    const input = h("input", { class: "qb-input", maxlength: 120, disabled: row.items.length >= MAX_ITEMS, placeholder: row.items.length ? "or…" : "Type a name, word or pick below", autocomplete: "off", spellcheck: false });
    const menu = h("div", { class: "qb-menu hidden", role: "listbox" });
    let opts = [], sel = 0;
    const add = (it) => {
      if (row.items.length >= MAX_ITEMS) return;
      if (!row.items.some((x) => same(x, it))) row.items.push(it);
      input.value = ""; close(); draw(); changed();
      const next = rowsBox.querySelectorAll(".qb-input")[rows().indexOf(row)];
      next?.focus();

    };
    const close = () => menu.classList.add("hidden");
    const paint = () => {
      opts = suggestions(input.value).filter((o) => !row.items.some((x) => same(x, o.it)));
      sel = Math.min(sel, Math.max(0, opts.length - 1));
      menu.replaceChildren(...opts.map((o, i) => h("button", { type: "button", role: "option", class: "qb-opt" + (i === sel ? " sel" : ""),
        onmousedown: (e) => { e.preventDefault(); add(o.it); } },
        o.color ? h("span", { class: "qb-dot", style: `background:${o.color}` }) : o.type ? h("span", { class: `qb-dot ent-${o.type}` }) : icon(o.it.t === "word" ? "search" : o.it.t === "cve" ? "shield" : o.it.t === "list" ? "tag" : "scope"),
        h("span", { class: "qb-opt-name" }, o.it.t === "type" ? `Any ${TYPE_NAMES[o.it.type]}` : o.it.t === "cve" ? (o.it.kev ? "CISA KEV CVE" : "Any CVE") : o.it.t === "list" ? itemLabel(o.it, ctx).replace(/^list /, "") : itemLabel(o.it, ctx)),
        h("span", { class: "qb-opt-hint" }, o.it.t === "word" ? "Word or phrase · Enter" : o.hint))));
      menu.classList.toggle("hidden", !opts.length);
    };
    input.addEventListener("click", () => { sel = 0; paint(); });
    input.addEventListener("input", () => { sel = 0; paint(); });
    input.addEventListener("blur", () => setTimeout(close, 120));
    input.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); sel = (sel + (e.key === "ArrowDown" ? 1 : -1) + opts.length) % Math.max(1, opts.length); paint(); }
      else if (e.key === "Enter") { e.preventDefault(); if (!menu.classList.contains("hidden") && opts[sel]) add(opts[sel].it); else paint(); }
      else if (e.key === "Escape") { if (!menu.classList.contains("hidden")) { e.stopPropagation(); close(); } }
      else if (e.key === "Backspace" && !input.value && row.items.length) { row.items.pop(); draw(); changed(); }
    });
    if (input.disabled) input.placeholder = "40 items maximum";
    const or = row.items.length && !input.disabled
      ? h("button", { type: "button", class: "btn small ghost", onclick: () => { input.focus(); paint(); } }, "OR condition")
      : null;
    return [or, h("div", { class: "qb-pick" }, input, menu)];
  }

  function refresh(row) {
    draw();
    changed();
    if (row) rowsBox.querySelectorAll(".qb-input")[rows().indexOf(row)]?.focus();
  }

  function draw() {
    const full = rows().length >= MAX_ROWS;
    addButtons.querySelectorAll("button").forEach(b => { b.disabled = full; });
    function rowView(row, i, group) {
      const lead = row.op === "not" ? "Exclude" : i ? "AND" : "Stories naming";
      return h("div", { class: "qb-row " + row.op },
        h("div", { class: "qb-lead" }, h("b", {}, lead), h("span", { class: "muted" }, "any of")),
        h("div", { class: "qb-items" }, ...row.items.map((it, j) => chip(it, () => {
          row.items.splice(j, 1); refresh(row);
        })), picker(row)),
        group.length > 1 || group === excluded ? h("button", { type: "button", class: "icon-btn tiny qb-del",
          title: "Remove this condition", onclick: () => { group.splice(i, 1); refresh(); } }, icon("x")) : h("span"));
    }
    rowsBox.replaceChildren(...groups.flatMap((group, i) => {
      const panel = h("section", { class: "qb-group" }, ...group.map(rowView),
        h("div", { class: "qb-add" },
          h("button", { type: "button", class: "btn small", disabled: full, onclick: () => {
            group.push(blank()); refresh(group.at(-1));
          } }, icon("arrow-down"), "AND condition"),
          groups.length > 1 ? h("button", { type: "button", class: "btn small ghost", onclick: () => {
            groups.splice(i, 1); refresh();
          } }, "Remove group") : null));
      return i ? [h("strong", { class: "qb-or" }, "OR"), panel] : [panel];
    }), ...(excluded.length ? [h("strong", {}, "Exclude from all groups"), ...excluded.map(rowView)] : []));
  }

  const whereSeg = h("div", { class: "seg" }, ...WHERE.map(([v, t]) => h("button", { type: "button", class: v === where ? "active" : "",
    onclick: (e) => { where = v; whereSeg.querySelectorAll("button").forEach((b) => b.classList.toggle("active", b === e.currentTarget)); changed(); } }, t)));
  const catChips = h("div", { class: "chips" }, ...categories.map((c) => {
    const b = h("button", { type: "button", class: "chip" + (cats.has(c) ? " active" : ""), onclick: () => { if (cats.has(c)) cats.delete(c);
      else if (cats.size < 50) cats.add(c);
      b.classList.toggle("active", cats.has(c));
      updateCategories();
      changed(); } }, c);
    return b;
  }));

  function updateCategories() {
    catChips.querySelectorAll("button").forEach((b) => { b.disabled = cats.size >= 50 && !cats.has(b.textContent); });
  }
  updateCategories();
  const addButtons = h("div", { class: "qb-add" },
    h("button", { type: "button", class: "btn small", onclick: () => {
      const row = blank(); groups.push([row]); refresh(row);
    } }, "OR group"),
    h("button", { type: "button", class: "btn small ghost", onclick: () => {
      excluded.push({ op: "not", items: [] }); refresh(excluded.at(-1));
    } }, icon("x"), "Exclude"));
  draw();
  box.append(
    rowsBox, addButtons,
    h("div", { class: "qb-opts" },
      h("div", { class: "w-field" }, h("span", { class: "f-label" }, "Search in"), whereSeg,
        h("span", { class: "f-help" }, "Full story: Turmfalke tries to read up to 60 new articles per refresh.")),
      h("div", { class: "w-field" }, h("span", { class: "f-label" }, "Only in categories"), catChips, h("span", { class: "f-help" }, "None selected = all feeds"))),
  );

  function getSpec() {
    const populated = group => group.filter(r => r.items.length);
    const result = { rows: populated(excluded), where, categories: [...cats] };
    if (groups.length === 1) result.rows.unshift(...populated(groups[0]));
    else result.groups = groups.map(populated);
    return result;
  }
  return { el: box, spec: getSpec, sentence: () => sentence(getSpec(), ctx) };
}
