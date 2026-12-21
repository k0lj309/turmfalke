// Indicators: render extracted IOCs with lookup links and EPSS, and the lookup dialog (L).
import { h, api, copy, ext, icon, modal } from "./util.js";
import { TYPE_LABELS, lookupLinks } from "./tools.js";

// Defang a value for safe sharing (mirrors ioc.py closely enough for UI use)
export function defangValue(v) {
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

export async function loadEpss(cves, container) {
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

// ---------- IOC rendering (shared by article view, profiles and the lookup) -------
export function renderIocs(box, iocs, kev = {}) {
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

// ---------- lookup (top bar, or the search button on iPad and iPhone) -------------
// Paste one indicator or a whole report/email/log: every indicator with its lookup links.
export async function openLookup(text = "") {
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
      h("span", { class: "spacer" }), h("span", { class: "muted small" }, "Defanged values are recognised. Nothing is sent to any outside service until you click a link.")),
    results));
  if (text) run(); else setTimeout(() => input.focus(), 0);
}
