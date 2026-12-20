// ---------- helpers ----------------------------------------------------------
// All untrusted text (feed titles, summaries, notes) goes in via textContent only.
export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "style") el.style.cssText = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "href") el.setAttribute("href", safeUrl(v));
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
export const $ = (s) => document.querySelector(s);
export const $$ = (s) => [...document.querySelectorAll(s)];
export function safeUrl(u) {
  try {
    const url = new URL(u, location.href);
    return ["http:", "https:"].includes(url.protocol) ? url.href : "#";
  } catch { return "#"; }
}
export const ext = (href, text, cls = "") => h("a", { href, target: "_blank", rel: "noopener noreferrer", class: cls }, text);
export const tag = (color, text, title) => h("span", { class: "tag", style: `--c:${color}`, title }, h("span", { class: "d" }), text);

export async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: {}, keepalive: !!opts.keepalive };
  if (init.method !== "GET") init.headers["X-CTIWB"] = "1";
  if (opts.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  const res = await fetch(path, init);
  if (res.status === 401) { location.href = "/login"; throw new Error("Signed out"); }
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("json") ? await res.json() : await res.text();
  if (!res.ok) throw new Error((data && data.detail) || res.statusText);
  return data;
}

export function ago(iso) {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
export const fmtDate = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
export const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

let toastTimer;
export function toast(msg, action) {
  const t = $("#toast");
  t.replaceChildren(h("span", {}, msg));
  if (action) t.append(h("button", { class: "btn small", onclick: () => { action.fn(); t.classList.add("hidden"); } }, action.label));
  t.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add("hidden"), action ? 8000 : 3200);
}

export async function copy(text, what = "Copied") {
  try { await navigator.clipboard.writeText(text); toast(what); }
  catch { toast("Clipboard blocked by the browser"); }
}

export function modal(title, body) {
  $("#modal-title").textContent = title;
  $("#modal-body").replaceChildren(body);
  $("#modal").classList.remove("hidden");
}
export const closeModal = () => $("#modal").classList.add("hidden");


// Icons come from one SVG sprite (static/icons.svg), drawn with currentColor.
const SVG_NS = "http://www.w3.org/2000/svg";
export function icon(name, cls = "") {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", `ic ${cls}`.trim());
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(SVG_NS, "use");
  use.setAttribute("href", `/static/icons.svg#${name}`);
  svg.append(use);
  return svg;
}
export function setIcon(el, name) {
  el.querySelector("use")?.setAttribute("href", `/static/icons.svg#${name}`);
}
