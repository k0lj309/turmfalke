import { flag } from "./trends.js";
import { h, $, api, modal, closeModal, toast, icon, ago } from "./util.js";

const types = { actor: "Threat actor", malware: "Malware", ransomware: "Ransomware group", product: "Vendor or product" };
const button = (text, onclick, style = "") => h("button", { type: "button", class: "btn small " + style, onclick }, text);
const select = (label, options) => h("select", { class: "input", "aria-label": label },
  ...Object.entries(options).map(([value, name]) => h("option", { value }, name)));
const values = (items, key) => [...new Set(items.flatMap(e => e[key]))].sort();

function origin(code) {
  if (!code) return "—";
  if (code === "crime") return "Cybercrime";
  if (!/^[A-Z]{2}$/.test(code)) return code;
  return flag(code);
}

function spark(days) {
  const peak = Math.max(1, ...days);
  return h("span", { class: "cat-spark", "aria-hidden": true }, ...days.map(n =>
    h("i", { style: "height:" + (n ? Math.max(20, 100 * n / peak) : 6) + "%", class: n ? "hit" : "" })));
}

export function initCatalog(profile, onSave, watch) {
  const box = $("#tab-catalog");
  const prefs = JSON.parse(localStorage.getItem("kestrel-catalog") || "{}");
  let entries = [], collections = [], active = null;
  let filter = prefs.filter || "all", sort = prefs.sort || "mentions", desc = prefs.desc ?? true;
  const selected = new Set();
  const nav = h("aside", { class: "cat-nav" });
  const panel = h("aside", { class: "cat-detail hidden" });
  const results = h("div", { class: "catalog-results" });
  const bulk = h("div", { class: "catalog-tools cat-bulk" });
  const count = h("span", { class: "muted small" });
  const groupTools = h("span", { class: "catalog-tools cat-group-tools" });
  const search = h("input", { class: "input", type: "search", placeholder: "Search names or aliases", oninput: changeFilter });
  const tag = select("Filter by tag", {});
  tag.onchange = changeFilter;
  const columns = { name: "Name", type: "Type", origin: "Origin", aliases: "Aliases", mentions: "Articles · 30d", last: "Last seen", watches: "Watches" };
  const order = select("Sort catalog", {...columns,collections:"Collection"});
  order.onchange = () => setSort(order.value);
  const title = h("h2", {}, "Catalog");
  const filters = button("Filters", () => nav.classList.toggle("open"), "cat-filters");
  box.append(nav, h("div", { class: "cat-main" },
    h("div", { class: "catalog-tools" }, title, count, groupTools, h("span", { class: "spacer" }), button("+ Add entity", () => edit({}), "primary")),
    h("div", { class: "catalog-tools cat-search" }, filters, search, tag, order,
      button("Reset", () => { filter = "all"; search.value = tag.value = ""; changeFilter(); }, "ghost")),
    bulk, results), panel);

  async function show() {
    closePanel();
    selected.clear();
    try {
      [entries, collections] = await Promise.all([api("/api/catalog"), api("/api/catalog/collections")]);
      const tags = values(entries, "tags");
      const prev = tag.value || prefs.tag;
      tag.replaceChildren(h("option", { value: "" }, "All tags"), ...tags.map(n => h("option", {}, n)));
      tag.value = tags.includes(prev) ? prev : "";
      tag.hidden = !tags.length;
      render();
    } catch (e) { toast(e.message); }
  }

  function closePanel() {
    active = null;
    panel.classList.add("hidden");
    results.querySelector(".current")?.classList.remove("current");
  }

  function changeFilter() {
    selected.clear();
    closePanel();
    render();
  }

  function setSort(key) {
    desc = sort === key ? !desc : ["last", "mentions", "aliases", "watches"].includes(key);
    sort = key;
    render();
  }

  function navigation() {
    const groups = [
      ["Browse", [["all", "All entities", () => true], ...Object.keys(types).map((key, i) =>
        [key, ["Threat actors", "Malware", "Ransomware", "Vendors & products"][i], e => e.type === key])]],
      ["Activity", [["recent", "Mentioned · 30d", e => e.mentions], ["quiet", "No mentions · 30d", e => !e.mentions],
        ["watched", "In active watches", e => e.watches.length], ["unwatched", "No active watch", e => !e.watches.length]]],
      ["My changes", [["local", "Custom entities", e => e.id.startsWith("local-")],
        ["edited", "Edited defaults", e => e.modified && !e.id.startsWith("local-")], ["disabled", "Disabled", e => !e.enabled]]],
      ["Collections", collections.map(n => ["collection:" + n, n, e => e.collections.includes(n)])],
    ];
    const current = groups.flatMap(g => g[1]).find(g => g[0] === filter) || groups[0][1][0];
    filter = current[0];
    title.textContent = filter === "all" ? "All entities" : current[1];
    nav.replaceChildren(button("Close filters", () => nav.classList.remove("open"), "cat-filters"));
    for (const [label, items] of groups) {
      nav.append(h("div", { class: "eyebrow" }, label));
      for (const [key, text, match] of items) {
        const choose = button([h("span", {}, text), h("span", { class: "muted" }, entries.filter(match).length)], () => {
          filter = key; nav.classList.remove("open"); changeFilter();
        }, "cat-choice" + (key === filter ? " chosen" : ""));
        nav.append(choose);
      }
    }
    nav.append(button("+ New collection", () => organize("create"), "ghost"));
    groupTools.replaceChildren(...(filter.startsWith("collection:") ? [
      button("Watch collection", () => watch({ kind: "builder", spec: { rows: [{ op: "any", items: [{ t: "collection", name: current[1] }] }] } })),
      button("Rename", () => organize("rename")), button("Delete", () => organize("delete"))] : []));
    return current[2];
  }

  function organize(action, field = "collections") {
    const old = filter.startsWith("collection:") ? filter.slice(11) : "";
    const input = h("input", { class: "input", required: true, maxlength: 120, list: "cat-options",
      placeholder: field === "tags" ? "Tag name" : "Collection name", value: action === "rename" || action === "delete" || (action === "remove" && field === "collections") ? old : "" });
    const error = h("p", { class: "w-error" });
    const form = h("form", { class: "w-field" },
      action === "delete" ? h("p", {}, "Delete “" + old + "”? Its entities will be kept.") : input,
      h("datalist", { id: "cat-options" }, ...(field === "tags" ? values(entries, field) : collections).map(n => h("option", { value: n }))),
      error, h("button", { class: "btn primary", type: "submit" }, action === "delete" ? "Delete collection" : "Apply"));
    form.onsubmit = async ev => {
      ev.preventDefault();
      const name = input.value.trim();
      try {
        const ids = [...selected].filter(id=>entries.find(e=>e.id===id)[field].includes(name) === (action==="remove"));
        await api("/api/catalog/organize", { method: "POST", body: { action, field, name, old, ids: [...selected] } });
        onSave();
        if (action === "rename") filter = "collection:" + name;
        if (action === "delete") filter = "all";
        selected.clear(); closePanel(); closeModal(); await show();
        toast("Catalog updated", ids.length && ["add","remove"].includes(action) ? {label:"Undo",fn:async()=>{
          await api("/api/catalog/organize",{method:"POST",body:{field,ids,name,action:action==="add"?"remove":"add"}});
          onSave(); await show();
        }} : undefined);
      } catch (e) { error.textContent = e.message; }
    };
    modal(({ create: "New collection", rename: "Rename collection", delete: "Delete collection", add: "Add to " + field, remove: "Remove from " + field })[action], form);
    input.focus();
  }

  function startWatch(ids) {
    watch({ kind: "builder", spec: { rows: [{ op: "any", items: ids.map(id => ({ t: "entity", id })) }] } });
  }

  function render() {
    const match = navigation();
    Object.assign(prefs, { filter, tag: tag.value, sort, desc });
    localStorage.setItem("kestrel-catalog", JSON.stringify(prefs));
    const q = search.value.trim().toLowerCase();
    const matches = entries.filter(e => match(e) && (!tag.value || e.tags.includes(tag.value)) &&
      [e.name, ...e.aliases].some(n => n.toLowerCase().includes(q)));
    const value = e => sort==="collections" ? e.collections.join(", ") : Array.isArray(e[sort]) ? e[sort].length : e[sort];
    matches.sort((a, b) => {
      const x = value(a), y = value(b);
      return (desc ? -1 : 1) * (typeof x === "number" ? x - y : x.localeCompare(y)) || a.name.localeCompare(b.name);
    });
    count.textContent = matches.length + " of " + entries.length;
    order.value = sort;
    const all = h("input", { type: "checkbox", "aria-label": "Select all filtered entities", disabled: !matches.length,
      onchange: () => { for (const e of matches) all.checked ? selected.add(e.id) : selected.delete(e.id); render(); } });
    function updateBulk() {
      const n = selected.size;
      all.checked = n > 0 && n === matches.length;
      all.indeterminate = n > 0 && !all.checked;
      bulk.replaceChildren();
      if (n) bulk.append(h("b", {}, n + " selected"), button("+ Collection", () => organize("add")),
        button("− Collection", () => organize("remove")), button("+ Tag", () => organize("add", "tags")),
        button("− Tag", () => organize("remove", "tags")),
        n <= 40 ? button("Watch selected", () => startWatch([...selected]), "primary") : "Select up to 40 for a watch",
        button("Clear", () => { selected.clear(); render(); }, "ghost"));
    }
    updateBulk();
    results.scrollTop = 0;
    results.replaceChildren(h("div", { class: "catalog-row cat-head" }, all, ...Object.entries(columns).map(([key, text]) =>
      button([text, sort === key ? icon(desc ? "arrow-down" : "arrow-up") : null], () => setSort(key), "ghost"))));
    for (const e of matches) {
      const check = h("input", { type: "checkbox", "aria-label": "Select " + e.name, checked: selected.has(e.id),
        onchange: () => { check.checked ? selected.add(e.id) : selected.delete(e.id); updateBulk(); } });
      const row = h("div", { class: "catalog-row cat-item" + (active === e.id ? " current" : ""), onclick: ev => {
        if (ev.target !== check) details(e, row);
      } }, check, button(e.name + (e.enabled ? "" : " · Off"), null, "ghost cat-name"),
        h("span", { class: "chip ent ent-" + e.type }, types[e.type]), h("span", {}, origin(e.origin)),
        h("span", { title: e.aliases.join(", ") }, e.aliases.length),
        h("span", { class: "cat-activity" }, spark(e.daily), e.mentions),
        h("span", { class: "muted", title: e.last }, e.last ? ago(e.last) : "—"),
        h("span", { class: "cat-watch", title: e.watches.join(", ") || "No active entity watches" },
          e.watches.length ? [icon("bell"), " " + e.watches.length] : "—"));
      results.append(row);
    }
    if (!matches.length) results.append(h("p", { class: "muted" }, filter.startsWith("collection:")
      ? "No matching members. Select entities under All entities and choose + Collection to add them."
      : "No matching entities. Try another filter."));
  }

  async function details(e, row) {
    closePanel();
    active = e.id;
    row.classList.add("current");
    panel.classList.remove("hidden");
    const articles = h("div", {}, "Loading…");
    const field = (label, text) => [h("div", { class: "eyebrow" }, label), h("p", {}, text || "—")];
    panel.replaceChildren(h("div", { class: "catalog-tools" }, h("h2", {}, e.name), button("Close", closePanel)),
      h("p", { class: "muted" }, e.id.startsWith("local-") ? "Custom" : e.modified ? "Modified" : "Built-in", " · ", types[e.type], " · ", origin(e.origin), e.mitre ? " · " + e.mitre : ""),
      h("div", { class: "catalog-tools" }, button("Edit", () => edit(e), "primary"), button("Profile", () => profile(e.id)),
        button("Watch", () => startWatch([e.id]))),
      ...field("Aliases", e.aliases.join(", ")), ...field("Collections", e.collections.join(", ")), ...field("Tags", e.tags.join(", ")),
      ...field("Active watches · entity, type or collection", e.watches.join(", ")),
      h("div", { class: "eyebrow" }, "Recent articles · 30 days"), articles);
    try {
      const data = await api("/api/entities/" + e.id);
      articles.replaceChildren(...data.articles.slice(0, 6).map(a => h("p", {}, h("a", { href: a.link, target: "_blank", rel: "noopener" }, a.title))));
      if (!data.articles.length) articles.textContent = "No recent articles";
    } catch (err) { articles.textContent = err.message; }
  }

  function edit(e) {
    const form = h("form", { class: "catalog-form" });
    const fields = {};
    form.append(h("p", { class: "muted small catalog-help" }, "Tags filter the catalog. Collections are available in the query builder and update as you change members."));
    function add(key, label, input) {
      fields[key] = input;
      form.append(h("label", { class: "w-field" }, h("span", { class: "f-label" }, label), input));
    }
    add("name", "Name", h("input", { class: "input", required: true, maxlength: 120, value: e.name || "" }));
    add("type", "Type", select("Type", types));
    fields.type.value = e.type || "actor";
    for (const [key, label] of [["origin", "Origin"], ["mitre", "MITRE group ID"]])
      add(key, label, h("input", { class: "input", value: e[key] || "" }));
    const multi = { aliases: "Aliases · one per line, prefix* allowed", tags: "Tags · one per line",
      collections: "Collections · one per line", skip_sources: "Ignore sources containing · one per line",
      exact_case: "Case-sensitive spellings · one per line", rl_groups: "ransomware.live group names · one per line" };
    for (const [key, label] of Object.entries(multi)) {
      const area = h("textarea", { class: "input", rows: 3 });
      area.value = (e[key] || []).join("\n");
      add(key, label, area);
      if (key === "collections") {
        const options = h("div", { class: "chips" });
        for (const name of collections) options.append(button("+ " + name, () => {
          area.value = [...new Set([...area.value.split("\n").filter(Boolean), name])].join("\n");
        }));
        form.append(options);
      }
    }
    for (const [key, label] of [["enabled", "Enable recognition"], ["match_name", "Match the name as well as aliases"]])
      add(key, label, h("input", { type: "checkbox", checked: e[key] !== false }));
    const error = h("p", { class: "w-error", role: "alert" });
    const submit = h("button", { type: "submit", class: "btn primary" }, "Save entity");
    async function save(body) {
      submit.disabled = true;
      try {
        await api("/api/catalog", { method: "POST", body });
        closePanel(); closeModal();
        onSave();
        await show();
      } catch (err) { error.textContent = err.message; }
      finally { submit.disabled = false; }
    }
    function draft() {
      const body = { id: e.id };
      for (const [key, input] of Object.entries(fields))
        body[key] = key in multi ? input.value.split("\n") : input.type === "checkbox" ? input.checked : input.value;
      return body;
    }
    const preview = h("div", { class: "catalog-help small" });
    let version = 0;
    form.oninput = () => {
      version++;
      const terms = x => [x.name,...x.aliases].map(t=>t.toLowerCase().trim());
      const own = terms(draft());
      const clashes = entries.filter(x=>x.id!==e.id && terms(x).some(t=>own.includes(t)));
      preview.textContent = clashes.length ? "Possible conflict with " + clashes.map(x=>x.name).join(", ") : "";
    };
    form.onsubmit = event => { event.preventDefault(); save(draft()); };
    form.append(preview, error, h("div", { class: "catalog-tools" }, submit,
      button("Preview matches", async () => {
        const seq = ++version;
        try {
          const r = await api("/api/catalog/preview", { method: "POST", body: draft() });
          if (seq === version) preview.replaceChildren(h("b", {}, r.count + " matches in 30 days"), ...r.examples.map(([src,before,term,after]) => h("p", {}, src+" · ", before,h("mark",{},term),after)));
        } catch (err) { if (seq === version) preview.textContent = err.message; }
      }),
      e.modified && !e.id.startsWith("local-") ? button("Restore defaults", () => {
        if (confirm("Restore this entity and remove its local tags and collections?")) save({ id: e.id, reset: true });
      }) : null));
    modal(e.id ? "Edit entity" : "Add entity", form);
    fields.name.focus();
  }
  return { show };
}
