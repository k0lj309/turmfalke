// Review a story before it goes to MISP or into a STIX file, and the Sharing settings.
import { h, $, api, ago, ext, icon, modal, toast } from "./util.js";

const KIND = {
  actor: "Threat actors", malware: "Malware & tools", ransomware: "Ransomware groups", product: "Vendors & products",
  cve: "CVEs", attack: "ATT&CK techniques", ipv4: "IPv4", ipv6: "IPv6", domain: "Domains", url: "URLs", email: "Emails",
  asn: "ASNs", sha256: "SHA-256", sha1: "SHA-1", md5: "MD5",
};
const NAMES = ["actor", "malware", "ransomware", "product"];
const DETECTABLE = new Set(["ipv4", "ipv6", "domain", "url", "email", "sha256", "sha1", "md5"]);

const TLP = [["", "No TLP"], ["clear", "TLP:CLEAR"], ["green", "TLP:GREEN"], ["amber", "TLP:AMBER"], ["amber+strict", "TLP:AMBER+STRICT"], ["red", "TLP:RED"]];

export async function openShare(it, { openSettings, onSent }) {
  const body = h("div", { class: "share" }, h("p", { class: "muted" }, "Reading the article…"));
  modal("Review and share", body);
  let draft;
  try { draft = await api(`/api/articles/${it.id}/share`); }
  catch (e) { body.replaceChildren(h("p", { class: "muted" }, `Failed: ${e.message}`)); return; }

  const items = draft.items;
  const title = h("input", { class: "input", value: draft.title, maxlength: 500, "aria-label": "Title" });
  const tlp = h("select", { class: "input", "aria-label": "TLP" }, ...TLP.map(([v, t]) => h("option", { value: v }, t)));
  tlp.value = draft.tlp ?? localStorage.getItem("ctiwb-share-tlp") ?? "";
  tlp.addEventListener("change", () => localStorage.setItem("ctiwb-share-tlp", tlp.value));
  const tags = h("input", { class: "input", value: draft.tags.join(", "), placeholder: "Tags, separated by commas (optional)", "aria-label": "Tags" });
  const list = h("div", { class: "share-list" });
  const hints = h("p", { class: "muted small", role: "status" });
  const status = h("div", { class: "share-status", role: "status" });
  const count = h("span", { class: "muted small" });
  const send = h("button", { class: "btn primary small", onclick: sendToMisp }, draft.sent ? "Update in MISP" : "Send to MISP");
  const stix = h("button", { class: "btn small", onclick: downloadStix }, "Download STIX");

  function refreshCount() {
    const on = items.filter((i) => i.on);
    const detect = on.filter((i) => i.detect).length;
    count.textContent = `${on.length} of ${items.length} selected` + (detect ? ` · ${detect} for detection` : "");
    send.disabled = !on.length || !draft.misp.has_key;
    stix.disabled = !on.length;
  }

  function row(i) {
    const check = h("input", { type: "checkbox", "aria-label": `Include ${i.value}`, onchange: () => { i.on = check.checked; el.classList.toggle("off", !i.on); refreshCount(); } });
    check.checked = i.on;
    const value = h("input", { class: "input mono", value: i.value, spellcheck: "false", "aria-label": KIND[i.kind], readonly: NAMES.includes(i.kind) });
    value.addEventListener("change", async () => {
      const text = value.value.trim();
      try {
        const r = text ? await api(`/api/detect?value=${encodeURIComponent(text)}`) : {};
        if (!r.type) throw new Error(`“${text}” is not an indicator Turmfalke knows`);
        const moved = r.type !== i.kind;
        i.kind = r.type; i.value = r.value;
        if (!DETECTABLE.has(i.kind)) i.detect = false;
        i.match = i.lists = undefined;
        if (moved) render(); else value.value = i.value;
        refreshCount();
        loadHints();
      } catch (e) { value.value = i.value; toast(e.message); }
    });
    const detect = DETECTABLE.has(i.kind)
      ? h("label", { class: "check", title: "Tools may alert on this value. Leave off for harmless or shared infrastructure." },
        h("input", { type: "checkbox", checked: i.detect, onchange: (e) => { i.detect = e.target.checked; refreshCount(); } }), "Detection") : null;
    const ignore = NAMES.includes(i.kind) ? null
      : h("button", { class: "btn small ghost", title: "Never offer this value again", onclick: () => ignoreValue(i) }, "Ignore");
    const linked = i.match
      ? h("label", { class: "check", title: `Links to “${i.match}” in MISP. Untick to send it as plain text.` },
        h("input", { type: "checkbox", checked: i.link !== false, onchange: (e) => { i.link = e.target.checked; } }), `Link: ${i.match}`) : null;
    const el = h("div", { class: `share-row${i.on ? "" : " off"}` }, check, value, linked, detect, ignore,
      i.lists ? h("div", { class: "share-warn" }, icon("alert"), `Often harmless. On MISP's lists: ${i.lists.join(", ")}`) : null);
    return el;
  }

  function render() {
    list.replaceChildren(...Object.keys(KIND).flatMap((kind) => {
      const group = items.filter((i) => i.kind === kind);
      if (!group.length) return [];
      const setAll = (on) => { group.forEach((i) => { i.on = on; }); render(); };
      return [h("div", { class: "ioc-group" },
        h("div", { class: "ioc-group-head" }, KIND[kind], h("span", { class: "cnt" }, group.length), h("span", { class: "spacer" }),
          h("button", { class: "btn small ghost", onclick: () => setAll(true) }, "All"),
          h("button", { class: "btn small ghost", onclick: () => setAll(false) }, "None")),
        ...group.map(row))];
    }));
    if (!items.length) list.append(h("p", { class: "muted small" }, "Nothing was recognised in this article. Add indicators below."));
    refreshCount();
  }

  // Ask MISP which names it can link and which values are on its warning lists. Only hints:
  // nothing is unticked here, and sharing works without them.
  let asked = 0;
  async function loadHints() {
    if (!draft.misp.has_key || !items.length) return;
    const turn = ++asked;
    hints.textContent = "Checking with MISP…";
    let r;
    try { r = await api("/api/share/enrich", { method: "POST", body: { items: items.map(({ kind, value }) => ({ kind, value })) } }); }
    catch (e) { r = { links: [], warnings: [], error: e.message }; }
    if (turn !== asked) return;
    const same = (a, b) => a.toLowerCase() === b.toLowerCase();
    for (const i of items) {
      i.match = r.links.find((l) => l.kind === i.kind && same(l.value, i.value))?.label;
      i.lists = r.warnings.find((w) => same(w.value, i.value))?.lists;
    }
    hints.textContent = r.error ? `No links or warnings from MISP: ${r.error}. You can still share.`
      : r.lists === 0 ? "No warning lists are enabled in MISP, so known harmless values aren't marked."
        : r.warnings.length ? "" : "No value is on MISP's warning lists. That doesn't prove they are malicious.";
    const typing = list.contains(document.activeElement) && document.activeElement.matches("input.mono:not([readonly])");
    if (typing) document.activeElement.addEventListener("blur", () => setTimeout(render), { once: true });
    else render();
  }

  async function ignoreValue(i) {
    const change = (ignore) => api("/api/share/ignored", { method: "POST", body: { kind: i.kind, value: i.value, ignore } });
    try { await change(true); } catch (e) { toast(e.message); return; }
    const at = items.indexOf(i);
    items.splice(at, 1);
    render();
    toast(`${i.value} won't be offered again`, { label: "Undo", fn: async () => { await change(false); items.splice(at, 0, i); render(); } });
  }

  const add = h("input", { class: "input mono", placeholder: "Add an indicator, e.g. evil[.]com", spellcheck: "false", "aria-label": "Add an indicator" });
  async function addValue() {
    const text = add.value.trim();
    if (!text) return;
    try {
      const r = await api(`/api/detect?value=${encodeURIComponent(text)}`);
      if (!r.type) throw new Error(`“${text}” is not an indicator Turmfalke knows`);
      const same = items.find((i) => i.kind === r.type && i.value.toLowerCase() === r.value.toLowerCase());
      if (same) same.on = true; else items.push({ kind: r.type, value: r.value, on: true, detect: false });
      add.value = "";
      render();
      loadHints();
    } catch (e) { toast(e.message); }
  }
  add.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addValue(); } });

  const payload = () => ({
    title: title.value, tlp: tlp.value, tags: tags.value.split(",").map((t) => t.trim()).filter(Boolean),
    items: items.filter((i) => i.on).map(({ kind, value, detect, link }) => ({ kind, value, detect, link: link !== false })),
  });

  async function sendToMisp() {
    send.disabled = true;
    status.textContent = "Sending…";
    try {
      const r = await api(`/api/articles/${it.id}/share/misp`, { method: "POST", body: payload() });
      status.replaceChildren(h("span", {},
        `${r.updated ? "Updated" : "Created"} as an unpublished draft with ${r.attributes} entries${r.links ? ` and ${r.links} link${r.links === 1 ? "" : "s"}` : ""}. `, ext(r.link, "Open in MISP"),
        r.was_published ? h("div", {}, "The event had already been published in MISP. Publish it again there to share this change.") : null,
        r.kept_tlp ? h("div", {}, `${r.kept_tlp} was set in MISP and stays.`) : null,
        r.rejected.length ? h("div", {}, `MISP did not accept: ${r.rejected.join(", ")}`) : null));
      send.textContent = "Update in MISP";
      onSent();
    } catch (e) { status.textContent = `Not sent: ${e.message}`; }
    refreshCount();
  }

  async function downloadStix() {
    try {
      const bundle = await api(`/api/articles/${it.id}/share/stix`, { method: "POST", body: payload() });
      const url = URL.createObjectURL(new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" }));
      const a = document.createElement("a");
      a.href = url; a.download = `turmfalke-${it.id}.stix.json`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) { status.textContent = `No file created: ${e.message}`; }
  }

  body.replaceChildren(h("div", {},
    h("p", { class: "muted small" }, draft.misp.has_key ? "Your MISP checks the values below for links and warnings, but stores nothing until you press Send. Untick or correct anything that shouldn't go out. Your notes are never included."
      : "Nothing leaves Turmfalke until you press a button below. Untick or correct anything that shouldn't go out. Your notes are never included."),
    draft.error ? h("p", { class: "muted small" }, draft.error) : null,
    title,
    h("div", { class: "row share-marks" }, tlp, tags),
    h("p", { class: "muted small" }, "Source: ", ext(draft.link, draft.link)),
    hints,
    list,
    h("div", { class: "row" }, add, h("button", { class: "btn small", onclick: addValue }, "Add")),
    draft.ignored ? h("p", { class: "muted small" }, `${draft.ignored} ignored value${draft.ignored === 1 ? "" : "s"} left out (Settings → Sharing).`) : null,
    h("div", { class: "share-foot" }, count, h("span", { class: "spacer" }), stix, send,
      status,
      draft.misp.has_key ? null : h("div", { class: "share-status" }, "MISP isn't connected yet. ", h("button", { class: "btn small ghost", onclick: openSettings }, "Set it up")),
      draft.sent ? h("div", { class: "share-status muted" }, `Sent ${ago(draft.sent.sent)} as `, ext(`${draft.sent.url}/events/view/${draft.sent.event_id}`, `event ${draft.sent.event_id}`), ". Entries added in MISP stay untouched.") : null)));
  render();
  loadHints();
}

export async function renderSharing() {
  const root = $("#sharing-body");
  let conn, ignored;
  try { [conn, ignored] = await Promise.all([api("/api/misp"), api("/api/share/ignored")]); }
  catch (e) { root.replaceChildren(h("p", { class: "muted" }, e.message)); return; }

  const url = h("input", { class: "input", type: "url", value: conn.url, placeholder: "https://misp.example.org", "aria-label": "MISP address" });
  const key = h("input", { class: "input", type: "password", autocomplete: "off", placeholder: conn.has_key ? "Saved. Enter a new one to replace it" : "API key", "aria-label": "MISP API key" });
  const tls = h("input", { type: "checkbox", checked: conn.verify_tls });
  const status = h("span", { class: "muted small", role: "status" });
  const field = (label, help, control) => h("div", { class: "field" },
    h("div", {}, h("div", { class: "f-label" }, label), h("div", { class: "f-help" }, help)), h("div", { class: "f-ctl" }, control));

  async function save() {
    status.textContent = "Connecting…";
    try {
      conn = await api("/api/misp", { method: "PUT", body: { url: url.value, key: key.value, verify_tls: tls.checked } });
      key.value = "";
      key.placeholder = conn.has_key ? "Saved. Enter a new one to replace it" : "API key";
      if (!conn.url) { status.textContent = "Disconnected"; return; }
      if (!conn.has_key) { status.textContent = "Saved. The API key is still missing."; return; }
      const r = await api("/api/misp/test", { method: "POST" });
      status.textContent = `Connected to MISP ${r.version}`;
    } catch (e) { status.textContent = e.message; }
  }

  const list = h("div", {});
  const paint = (items) => list.replaceChildren(...(items.length
    ? items.map((i) => h("div", { class: "share-row" }, h("span", { class: "mono share-value" }, i.value), h("span", { class: "muted small" }, KIND[i.kind]),
      h("button", { class: "icon-btn", title: "Offer again", "aria-label": `Offer ${i.value} again`, onclick: async () => {
        try { paint((await api("/api/share/ignored", { method: "POST", body: { ...i, ignore: false } })).items); } catch (e) { toast(e.message); }
      } }, icon("x"))))
    : [h("p", { class: "muted small" }, "None yet. Use “Ignore” in the review window for values that keep turning up.")]));
  paint(ignored.items);

  root.replaceChildren(
    h("div", { class: "card" }, h("h2", {}, "MISP"),
      h("div", { class: "fields" },
        field("Address", "Your MISP server, reachable from the computer or server that runs Turmfalke.", url),
        field("API key", "In MISP: My Profile → Auth keys. The key is never shown again or exported, but it is part of database backups.", key),
        field("Check the certificate", "Turn off only for your own MISP with a self-signed certificate.", h("label", { class: "switch" }, tls, h("span")))),
      h("div", { class: "row" }, h("button", { class: "btn primary small", onclick: save }, "Save and test"), status)),
    h("div", { class: "card" }, h("h2", {}, "Ignored indicators"), list));
}
