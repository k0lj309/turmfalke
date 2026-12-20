// Edit how Turmfalke recognises a threat actor, malware, ransomware group or product: its name,
// aliases and matching rules. Opened from an entity's profile in Trends ("Edit") or, for a new
// one, from the Trends search when a name isn't known yet.
import { h, api, modal, closeModal } from "./util.js";

const TYPES = { actor: "Threat actor", malware: "Malware", ransomware: "Ransomware group", product: "Vendor or product" };
const MULTI = {
  aliases: "Aliases · one per line, prefix* allowed",
  skip_sources: "Ignore sources containing · one per line",
  exact_case: "Case-sensitive spellings · one per line",
  rl_groups: "ransomware.live group names · one per line",
};
const button = (text, onclick, style = "") => h("button", { type: "button", class: "btn small " + style, onclick }, text);

// id: an entity id, or null for a new one (prefill: {name}). onSave(entity) runs after a save.
export async function editEntity(id, onSave, prefill = {}) {
  const entries = await api("/api/catalog");
  const e = (id && entries.find((x) => x.id === id)) || { ...prefill, aliases: [] };
  const form = h("form", { class: "catalog-form" });
  const fields = {};
  const add = (key, label, input) => {
    fields[key] = input;
    form.append(h("label", { class: "w-field" }, h("span", { class: "f-label" }, label), input));
  };
  add("name", "Name", h("input", { class: "input", required: true, maxlength: 120, value: e.name || "" }));
  add("type", "Type", h("select", { class: "input" }, ...Object.entries(TYPES).map(([v, n]) => h("option", { value: v }, n))));
  fields.type.value = e.type || "actor";
  for (const [key, label] of [["origin", "Origin"], ["mitre", "MITRE group ID"]])
    add(key, label, h("input", { class: "input", value: e[key] || "" }));
  for (const [key, label] of Object.entries(MULTI)) {
    const area = h("textarea", { class: "input", rows: 3 });
    area.value = (e[key] || []).join("\n");
    add(key, label, area);
  }
  for (const [key, label] of [["enabled", "Recognise it in stories"], ["match_name", "Match the name as well as aliases"]])
    add(key, label, h("input", { type: "checkbox", checked: e[key] !== false }));

  const error = h("p", { class: "w-error", role: "alert" });
  const submit = h("button", { type: "submit", class: "btn primary" }, "Save");
  const preview = h("div", { class: "catalog-help small" });
  const draft = () => {
    const body = { id: e.id };
    for (const [key, input] of Object.entries(fields))
      body[key] = key in MULTI ? input.value.split("\n") : input.type === "checkbox" ? input.checked : input.value;
    return body;
  };
  async function save(body) {
    submit.disabled = true;
    try {
      const saved = await api("/api/catalog", { method: "POST", body });
      closeModal();
      onSave(saved);
    } catch (err) { error.textContent = err.message; }
    finally { submit.disabled = false; }
  }
  let version = 0;
  form.oninput = () => {
    version++;
    const terms = (x) => [x.name, ...x.aliases].map((t) => String(t).toLowerCase().trim()).filter(Boolean);
    const own = terms(draft());
    const clashes = entries.filter((x) => x.id !== e.id && terms(x).some((t) => own.includes(t)));
    preview.textContent = clashes.length ? "Possible conflict with " + clashes.map((x) => x.name).join(", ") : "";
  };
  form.onsubmit = (ev) => { ev.preventDefault(); save(draft()); };
  form.append(preview, error, h("div", { class: "catalog-tools" }, submit,
    button("Preview matches", async () => {
      const seq = ++version;
      try {
        const r = await api("/api/catalog/preview", { method: "POST", body: draft() });
        if (seq === version) preview.replaceChildren(h("b", {}, r.count + " matches in 30 days"),
          ...r.examples.map(([src, before, term, after]) => h("p", {}, src + " · ", before, h("mark", {}, term), after)));
      } catch (err) { if (seq === version) preview.textContent = err.message; }
    }),
    e.modified && !e.id.startsWith("local-") ? button("Restore defaults", () => {
      if (confirm("Restore the built-in name, aliases and rules?")) save({ id: e.id, reset: true });
    }) : null));
  modal(e.id ? `Edit ${e.name}` : "Add an actor, malware or product", form);
  fields[e.id ? "aliases" : "name"].focus();
}
