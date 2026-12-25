// Settings: General, Alerts & digest, Keyword lists, Feeds, Lookups, Phone/Devices and Data.
// The Catalog section is rendered by catalog.js; app.js passes it in as showCatalog.
import { h, $, $$, ext, api, ago, toast, copy, modal, closeModal, icon } from "./util.js";
import { TYPE_LABELS, lookupConfig, builtinServices } from "./tools.js";
import { initAdmin } from "./admin.js";
import { renderSharing } from "./sharing.js";

export function initSettings({ state, prefs, savePrefs, applyTheme, segPaint, loadArticles, loadMeta, doRefresh, setFeedProblems, showCatalog }) {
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
      // This browser remembers the last choices on the News tab; the start settings are only
      // the defaults for a browser that has none yet (e.g. a phone opening Turmfalke the first time).
      const remembered = (key, fallback) => (prefs[key] ?? fallback);
      state.view = remembered("view", st.start_view);
      state.days = String(remembered("days", st.start_days));
      state.sort = remembered("sort", st.start_sort);
      state.unread = remembered("unread", st.start_unread);
      state.group = remembered("group", st.group_duplicates);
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
    ({ general: renderGeneral, alerts: renderAlerts, keywords: renderKeywordEditor, feeds: renderFeeds, lookups: renderLookups, sharing: renderSharing, phone: renderPhone, data: renderData, catalog: () => showCatalog() })[sec]?.();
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
      fSelect("start_view", "Start view", "What the News tab shows the first time a browser opens Turmfalke. After that it remembers your last choices.",
        [["all", "All articles"], ["high", "High priority"], ["matched", "Keyword matches"], ["kev", "CISA KEV"], ["starred", "Starred"]]),
      fSeg("start_days", "Time window", null, [["1", "24h"], ["3", "3d"], ["7", "7d"], ["30", "30d"]]),
      fSeg("start_sort", "Sort by", null, [["priority", "Priority"], ["newest", "Newest"]]),
      fToggle("start_unread", "Unread only", "Start with only unread stories in the list. The switch on the News tab is remembered per browser."),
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
      field("Desktop alerts in this browser", perm === "denied" ? "Blocked by the browser: allow notifications for this site in the browser's site settings." : state.notify ? "On. You'll get a notification for new matches below." : "Off. Same as the bell in the top bar.", btn),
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
    const auto = h("input", { type: "checkbox" });
    auto.checked = !!state.settings.auto_backup;
    auto.addEventListener("change", async () => { if (await saveSetting({ auto_backup: auto.checked })) renderBackups(); });
    $("#f-backup").replaceChildren(field("Back up once a day", "Copies the database and configuration while Turmfalke runs. Turn it off if the computer or server is already backed up another way.",
      h("label", { class: "switch" }, auto, h("span"))));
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

  return { loadAdmin, applySettings, saveSetting, renderSources };
}
