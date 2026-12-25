import { h, icon, fmtDate, ago, tag, escapeRe } from "./util.js";

export function articleRowRenderer(state, select, toggleStar) {
  return function rowFor(it, idx) {
    const top = it.matches[0];
    const barColor = it.kev.length ? "#e5484d" : top ? top.color : "transparent";
    const star = h("button", { class: "star" + (it.starred ? " on" : ""), title: "Star (S)", onclick: (e) => { e.stopPropagation(); toggleStar(idx); } }, icon("star"));
    return h("li", { class: `art${it.read ? " read" : ""}${idx === state.sel ? " sel" : ""}`, "data-idx": idx, onclick: () => select(idx) },
      h("div", { class: "bar", style: `background:${barColor}` }),
      h("div", {},
        h("div", { class: "title" }, h("span", { class: "unread-dot" }), it.title),
        h("div", { class: "meta" },
          h("span", { class: "src" }, it.source),
          h("span", { class: "sep" }, "·"),
          h("span", { title: fmtDate(it.published) }, ago(it.published)),
          it.kev.length ? h("span", { class: "tag kev", title: it.kev.join(", ") }, h("span", { class: "d" }), it.kev.length === 1 ? `KEV ${it.kev[0]}` : `KEV × ${it.kev.length}`) : null,
          ...it.matches.map((m) => tag(m.color, m.name, m.words.join(", "))),
          it.dupes.length ? h("span", { class: "tag outline", title: it.dupes.map((d) => d.source).join(", ") }, `+${it.dupes.length} source${it.dupes.length > 1 ? "s" : ""}`) : null,
          it.in_misp ? h("span", { class: "tag outline", title: "You sent this story to MISP" }, "In MISP") : null,
          it.note ? h("span", { class: "has-note", title: it.note }, icon("pencil"), "note") : null)),
      star);
  };
}

export function highlight(text, words) {
  const frag = document.createDocumentFragment();
  const uniq = [...new Set(words.filter(Boolean).map((w) => w.toLowerCase()))].sort((a, b) => b.length - a.length);
  if (!uniq.length) { frag.append(text); return frag; }
  const re = new RegExp(`(${uniq.map(escapeRe).join("|")})`, "gi");
  let last = 0;
  for (const m of text.matchAll(re)) {
    frag.append(text.slice(last, m.index), h("mark", {}, m[0]));
    last = m.index + m[0].length;
  }
  frag.append(text.slice(last));
  return frag;
}

