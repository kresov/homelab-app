/* homelab shell: the sidebar every app shares, the auto/light/dark switch, the small-screen drawer and the dashboard's
   app cards. Loaded synchronously in <head> by every page (see AGENTS.md, "The page skeleton"); the server prepends
   `window.HOMELAB_APPS = [...]` (apps.yml) as the first line. The pure functions (activeIndex, buildSidebar,
   summaryCards, resolveMode, ICONS) don't touch the DOM and are exported for node's tests.

   Sidebar: Dashboard (/) first, then one row per app. An app row is a button that expands the app's pages in place;
   the current app's pages come from the page's embedded menu, the others' from <prefix>api/menu, fetched the first
   time they are opened. Which apps are open is remembered per browser (localStorage "homelab-nav-open"). */
(function (root) {
  "use strict";

  var MODE_KEY = "homelab-mode";          // "light" | "dark"; absent (or "auto") = follow the system
  var OPEN_KEY = "homelab-nav-open";      // JSON list of app keys whose pages are expanded

  /* SVG path data, 24x24, stroked. certs' and ipam's nav_icons, plus the top level and stackctl's views. */
  var ICONS = {
    // top level
    dashboard: '<rect x="3" y="3" width="8" height="10" rx="1.5"/><rect x="13" y="3" width="8" height="6" rx="1.5"/><rect x="13" y="11" width="8" height="10" rx="1.5"/><rect x="3" y="15" width="8" height="6" rx="1.5"/>',
    docker: '<path d="M3 13h18c0 4-3.5 7-9 7s-9-3-9-7z"/><rect x="5" y="9" width="3" height="3"/><rect x="9" y="9" width="3" height="3"/><rect x="13" y="9" width="3" height="3"/><rect x="9" y="5" width="3" height="3"/>',
    cert: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6M8 13h8M8 17h5"/>',
    ipam: '<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="3" y="16" width="6" height="5" rx="1"/><rect x="15" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M6 16v-4h12v4"/>',
    // certs + ipam (base.html nav_icons)
    home: '<path d="M3 11 12 4l9 7"/><path d="M5 10v10h14V10"/>',
    box: '<path d="M21 8 12 3 3 8v8l9 5 9-5z"/><path d="M3 8l9 5 9-5M12 13v8"/>',
    radar: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="M12 12 18 6"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    "import": '<path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M4 19h16"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    gear: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"/>',
    moon: '<path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    auto: '<circle cx="12" cy="12" r="8.5"/><path d="M12 3.5v17a8.5 8.5 0 0 0 0-17z" fill="currentColor"/>',
    layers: '<path d="m12 3 9 5-9 5-9-5z"/><path d="m3 13 9 5 9-5"/>',
    grid: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
    vlan: '<path d="M4 6h16M4 12h16M4 18h16"/><circle cx="8" cy="6" r="1.5"/><circle cx="16" cy="12" r="1.5"/><circle cx="11" cy="18" r="1.5"/>',
    range: '<path d="M4 12h16"/><path d="M4 8v8M20 8v8"/>',
    pin: '<path d="M12 21s-7-6.2-7-11a7 7 0 0 1 14 0c0 4.8-7 11-7 11z"/><circle cx="12" cy="10" r="2.5"/>',
    vm: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
    plug: '<path d="M9 2v6M15 2v6"/><path d="M6 8h12v4a6 6 0 0 1-12 0z"/><path d="M12 18v4"/>',
    doc: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6M8 13h8M8 17h5"/>',
    code: '<path d="m8 8-4 4 4 4M16 8l4 4-4 4"/>',
    // stackctl
    overview: '<path d="M3 3v18h18"/><path d="m7 15 4-5 3 3 5-6"/>',
    all: '<rect x="3" y="3" width="7.5" height="7.5" rx="1.5"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="1.5"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="1.5"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="1.5"/>',
    internal: '<path d="M12 3 4 6v6c0 4.5 3.4 8.2 8 9 4.6-.8 8-4.5 8-9V6z"/>',
    dmz: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z"/>',
    activity: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
    deploy: '<path d="M12 15V3"/><path d="m7 8 5-5 5 5"/><path d="M4 21h16"/>'
  };

  var MODES = [["auto", "Follow the system"], ["light", "Light"], ["dark", "Dark"]];

  function esc(v) {
    return String(v === null || v === undefined ? "" : v)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function icon(name) {
    return '<svg viewBox="0 0 24 24" aria-hidden="true">' + (ICONS[name] || ICONS.box) + "</svg>";
  }

  /* The stored choice ("light" | "dark" | anything else = auto) and the system preference -> the mode to paint. */
  function resolveMode(choice, systemLight) {
    if (choice === "light" || choice === "dark") return choice;
    return systemLight ? "light" : "dark";
  }

  /* The item to highlight: the one flagged active, else the longest url that prefixes pathname, else -1. */
  function activeIndex(items, pathname) {
    items = items || [];
    for (var i = 0; i < items.length; i++) if (items[i] && items[i].active) return i;
    var best = -1, bestLen = -1, path = String(pathname || "");
    for (var j = 0; j < items.length; j++) {
      var url = items[j] && items[j].url;
      if (typeof url === "string" && url && path.indexOf(url) === 0 && url.length > bestLen) { best = j; bestLen = url.length; }
    }
    return best;
  }

  function itemLink(it, on) {
    var badge = "";
    if (it.badge !== null && it.badge !== undefined && it.badge !== "" && it.badge !== 0) {
      badge = "<b" + (it.badge_class ? ' class="' + esc(it.badge_class) + '"' : "") + ">" + esc(it.badge) + "</b>";
    }
    return '<a href="' + esc(it.url) + '"' + (on ? ' class="on" aria-current="page"' : "") + ">" + icon(it.icon) +
      '<span class="t">' + esc(it.label) + "</span>" + badge + "</a>";
  }

  /* One app's pages: grouped links. menu undefined = not fetched yet, null = the fetch failed. */
  function menuHtml(app, menu, highlight, pathname, settingsOn) {
    if (menu === undefined) return '<div class="nav-empty">loading…</div>';
    if (!menu) {
      return '<div class="nav-empty">menu unavailable</div>' +
        '<div class="nav-group"><a href="' + esc(app.prefix) + '">' + icon(app.icon) + '<span class="t">Open ' + esc(app.label) + "</span></a></div>";
    }
    var h = "", items = menu.items || [];
    var on = !highlight || settingsOn ? -1 : activeIndex(items, pathname);
    var group, open = false;
    items.forEach(function (it, i) {
      var g = it.group === undefined ? null : it.group;
      if (!open || g !== group) {
        if (open) h += "</div>";
        h += '<div class="nav-group">' + (g ? '<div class="nav-label">' + esc(g) + "</div>" : "");
        group = g; open = true;
      }
      h += itemLink(it, i === on);
    });
    if (open) h += "</div>";
    return h;
  }

  /* The sidebar's HTML: the brand, Dashboard, every app as an expandable row, the foot.
     currentKey: the page's app ("home" for the shell's own pages). menu: the page's embedded menu.
     opts.open: app keys to show expanded besides the current one; opts.menus: {key: menu|null} fetched so far;
     opts.curFolded: the current app was folded away (it starts open). */
  function buildSidebar(apps, currentKey, menu, pathname, opts) {
    apps = apps || [];
    opts = opts || {};
    var openKeys = opts.open || [], menus = opts.menus || {};
    var settings = currentKey !== "home" && menu ? menu.settings : null;
    var settingsOn = !!(settings && (settings.active ||
      (pathname && settings.url && String(pathname).indexOf(settings.url) === 0 && !(menu.items || []).some(function (x) { return x && x.active; }))));
    var home = currentKey === "home";
    var h = '<div class="side-top"><a class="brand" href="/"><span class="logo">HL</span><span>homelab<small>home.vinscak.net</small></span></a></div>';
    h += '<nav class="nav" aria-label="Apps">';
    h += '<div class="nav-app nav-home"><a class="app-link top-link' + (home ? " on" : "") + '" href="/"' +
      (home ? ' aria-current="page"' : "") + ">" + icon("dashboard") + '<span class="t">Dashboard</span></a></div>';
    apps.forEach(function (app) {
      var cur = app.key === currentKey;
      var open = cur ? !opts.curFolded : openKeys.indexOf(app.key) >= 0;
      var subId = "nav-sub-" + esc(app.key);
      h += '<div class="nav-app' + (open ? " open" : "") + (cur ? " cur" : "") + '" data-app="' + esc(app.key) + '">';
      h += '<button type="button" class="app-link' + (cur ? " cur" : "") + '" data-shell-expand="' + esc(app.key) + '" data-href="' + esc(app.prefix) +
        '" aria-expanded="' + open + '" aria-controls="' + subId + '">' + icon(app.icon) + '<span class="t">' + esc(app.label) + "</span></button>";
      h += '<div class="nav-sub" id="' + subId + '"' + (open ? "" : " hidden") + ">";
      if (open) h += menuHtml(app, cur ? menu : menus[app.key], cur, pathname, settingsOn);
      h += "</div></div>";
    });
    h += "</nav>";
    h += '<div class="side-foot">';
    if (settings) {
      h += '<a href="' + esc(settings.url) + '"' + (settingsOn ? ' class="on" aria-current="page"' : "") + ">" +
        icon(settings.icon || "gear") + esc(settings.label || "Settings") + "</a>";
    }
    h += '<div class="theme-switch" role="group" aria-label="Theme">';
    MODES.forEach(function (m) {
      h += '<button type="button" data-theme-choice="' + m[0] + '" title="' + m[1] + '" aria-label="' + m[1] + '" aria-pressed="false">' + icon(m[0] === "auto" ? "auto" : m[0] === "light" ? "sun" : "moon") + "</button>";
    });
    h += "</div></div>";
    return h;
  }

  /* The dashboard's app cards: one per app, from Promise.allSettled over the apps' /api/menu fetches (same order as apps).
     A rejected result, or one whose value isn't a menu object, gives a card that says "unavailable". */
  function summaryCards(apps, results) {
    apps = apps || [];
    results = results || [];
    return apps.map(function (app, i) {
      var r = results[i];
      var head = '<span class="label">' + icon(app.icon) + "<span>" + esc(app.label) + "</span></span>";
      if (!r || r.status !== "fulfilled" || !r.value || typeof r.value !== "object") {
        return '<a class="kpi shell-card down" href="' + esc(app.prefix) + '">' + head + '<span class="meta">unavailable</span></a>';
      }
      var rows = (r.value.summary || []).map(function (s) {
        var level = /^(ok|warn|due|muted)$/.test(s.level) ? s.level : "muted";
        var value = s.value === null || s.value === undefined ? "–" : s.value;
        return '<span class="shell-sum ' + level + '"><b>' + esc(value) + "</b> " + esc(s.label) + "</span>";
      }).join("");
      return '<a class="kpi shell-card" href="' + esc(app.prefix) + '">' + head +
        (rows ? '<span class="shell-sums">' + rows + "</span>" : '<span class="meta">open</span>') + "</a>";
    }).join("");
  }

  /* ---------- Docker node widgets (stackctl's pages and the dashboard draw the same card) ---------- */
  function fmtUptime(sec) {
    if (sec === null || sec === undefined) return null;
    var d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
    return d ? d + "d " + h + "h" : h ? h + "h " + m + "m" : m + "m";
  }
  function stat(label, pct, approx, sub) {
    var v = pct === null || pct === undefined ? null : Math.max(0, Math.min(100, pct));
    var lvl = v === null ? "" : v >= 90 ? " crit" : v >= 75 ? " warn" : "";
    return '<div class="hl-stat' + lvl + '"><span class="label">' + label + '</span><span class="value">' +
      (v === null ? "–" : esc(approx) + esc(pct) + "<small>%</small>") + "</span>" +
      '<span class="hl-bar" role="meter" aria-label="' + label + '" aria-valuemin="0" aria-valuemax="100"' + (v === null ? "" : ' aria-valuenow="' + v + '"') +
      '><i style="width:' + (v === null ? 0 : v) + '%"></i></span>' + (sub ? '<span class="meta">' + sub + "</span>" : "") + "</div>";
  }
  /* One node from stackctl's GET /docker/api/nodes/<cluster> ({Hostname, Status, Availability, ManagerStatus, metrics}). */
  function nodeCard(n) {
    n = n || {};
    var m = n.metrics || {};
    var healthy = n.Status === "Ready" && n.Availability === "Active";
    var approx = m.approx ? "~" : "";
    var tags = (n.ManagerStatus === "Leader" ? '<span class="hl-tag">leader</span>' : "") +
      (healthy ? "" : '<span class="hl-tag bad">' + esc(n.Status !== "Ready" ? n.Status : n.Availability) + "</span>");
    var up = fmtUptime(m.uptime_s);
    var body;
    if (m.error) {
      body = '<div class="hl-node-err" title="' + esc(m.error) + '">' + (/no known IP/i.test(m.error) ? "no known IP for this node" : "metrics unreachable") + "</div>";
    } else {
      body = '<div class="hl-stats">' +
        stat("CPU", m.cpu_used_pct, approx, m.containers !== null && m.containers !== undefined ? esc(m.containers) + " containers" : "") +
        stat("Memory", m.mem_used_pct, approx, m.mem_total_gb ? "of " + esc(m.mem_total_gb) + " GB" : "") +
        '<div class="hl-stat"><span class="label">Load</span><span class="value">' + (m.load1 === null || m.load1 === undefined ? "–" : esc(m.load1)) +
        '</span><span class="meta">1 min</span></div></div>';
    }
    var title = m.approx ? ' title="Approximate: the sum of container usage from docker stats, not host-wide"' : "";
    return '<div class="hl-node' + (healthy ? "" : " down") + '"' + title + '><div class="hl-node-head"><span class="hl-dot' + (healthy ? "" : " bad") + '"></span>' +
      '<span class="hl-host">' + esc(n.Hostname) + "</span>" + tags + (up ? '<span class="hl-up">up ' + esc(up) + "</span>" : "") + "</div>" + body + "</div>";
  }

  var api = { activeIndex: activeIndex, buildSidebar: buildSidebar, summaryCards: summaryCards, resolveMode: resolveMode, nodeCard: nodeCard,
              fmtUptime: fmtUptime, ICONS: ICONS };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  if (typeof document === "undefined") return;

  /* ---------- browser only from here ---------- */
  // plain assignments (configurable), so an app's own top-level `const` of the same name can't collide
  root.activeIndex = activeIndex; root.buildSidebar = buildSidebar; root.summaryCards = summaryCards; root.ICONS = ICONS;
  root.homelabNodeCard = nodeCard; root.homelabUptime = fmtUptime;

  var html = document.documentElement;
  var mq = root.matchMedia ? root.matchMedia("(prefers-color-scheme: light)") : null;

  function getChoice() {
    var m = null;
    try { m = localStorage.getItem(MODE_KEY); } catch (e) { /* storage blocked */ }
    return m === "light" || m === "dark" ? m : "auto";
  }
  function paintMode() {
    var choice = getChoice();
    html.setAttribute("data-mode", resolveMode(choice, mq && mq.matches));
    html.setAttribute("data-mode-choice", choice);
    var btns = document.querySelectorAll ? document.querySelectorAll("[data-theme-choice]") : [];
    for (var i = 0; i < btns.length; i++) btns[i].setAttribute("aria-pressed", String(btns[i].getAttribute("data-theme-choice") === choice));
  }
  // theme before first paint: the saved choice, else the system setting; auto keeps following the system
  paintMode();
  if (mq) {
    if (mq.addEventListener) mq.addEventListener("change", paintMode);
    else if (mq.addListener) mq.addListener(paintMode);
  }

  function readMenu() {
    var el = document.getElementById("shell-menu");
    if (!el) return null;
    try { return JSON.parse(el.textContent); } catch (e) { return null; }
  }

  function loadOpen() {
    try { var v = JSON.parse(localStorage.getItem(OPEN_KEY) || "[]"); return Array.isArray(v) ? v : []; } catch (e) { return []; }
  }
  function saveOpen(list) {
    try { localStorage.setItem(OPEN_KEY, JSON.stringify(list)); } catch (e) { /* just this page */ }
  }

  /* <prefix>api/menu, once per page per app; the dashboard and the sidebar share the promise. */
  var menuFetches = {};
  function fetchMenu(app) {
    if (!menuFetches[app.key]) {
      menuFetches[app.key] = (root.fetch ? fetch(app.menu, {
        headers: { Accept: "application/json" }, credentials: "same-origin",
        signal: (root.AbortSignal && AbortSignal.timeout ? AbortSignal.timeout(8000) : undefined)
      }).then(function (r) { return r.ok ? r.json() : Promise.reject(new Error(String(r.status))); })
        : Promise.reject(new Error("no fetch")));
    }
    return menuFetches[app.key];
  }
  root.homelabFetchMenu = fetchMenu;

  var state = { apps: [], key: "home", menu: null, open: [], menus: {}, curFolded: false };

  function render() {
    var side = document.getElementById("shell-side");
    if (!side) return;
    var scroll = side.querySelector(".nav") ? side.querySelector(".nav").scrollTop : 0;
    side.innerHTML = buildSidebar(state.apps, state.key, state.menu, root.location.pathname, { open: state.open, menus: state.menus, curFolded: state.curFolded });
    if (side.querySelector(".nav")) side.querySelector(".nav").scrollTop = scroll;
    paintMode();
  }

  function ensureMenu(app) {
    if (app.key === state.key || app.key in state.menus) return;
    fetchMenu(app).then(function (m) { state.menus[app.key] = m && typeof m === "object" ? m : null; },
                        function () { state.menus[app.key] = null; })
      .then(render);
  }

  function toggleApp(key) {
    var app = state.apps.filter(function (a) { return a.key === key; })[0];
    if (!app) return;
    var i = state.open.indexOf(key);
    var isOpen = i >= 0;
    if (key === state.key) {  // the current app starts open; a click folds it away for this page only
      state.curFolded = !state.curFolded;
      render();
      return;
    }
    if (isOpen) state.open.splice(i, 1); else state.open.push(key);
    saveOpen(state.open);
    render();
    if (!isOpen) ensureMenu(app);
  }

  function start() {
    state.apps = root.HOMELAB_APPS || [];
    state.key = (document.body && document.body.getAttribute("data-shell-app")) || "home";
    state.menu = state.key === "home" ? null : readMenu();
    state.open = loadOpen().filter(function (k) { return state.apps.some(function (a) { return a.key === k; }); });
    render();
    state.apps.forEach(function (a) { if (state.open.indexOf(a.key) >= 0) ensureMenu(a); });

    var overview = document.getElementById("shell-overview");
    if (overview && root.Promise) {
      Promise.allSettled(state.apps.map(fetchMenu)).then(function (results) { overview.innerHTML = summaryCards(state.apps, results); });
    }
  }

  // one delegated listener, so buttons rendered later (the sidebar's own) work too
  document.addEventListener("click", function (ev) {
    var t = ev.target && ev.target.closest ? ev.target : null;
    if (!t) return;
    var choice = t.closest("[data-theme-choice]");
    var expand = t.closest("[data-shell-expand]");
    if (choice) {
      var c = choice.getAttribute("data-theme-choice");
      try { if (c === "auto") localStorage.removeItem(MODE_KEY); else localStorage.setItem(MODE_KEY, c); } catch (e) { /* private window */ }
      paintMode();
    } else if (expand) {
      toggleApp(expand.getAttribute("data-shell-expand"));
    } else if (t.closest("[data-shell-toggle]")) {
      document.body.classList.toggle("shell-open");
    } else if (t.closest("[data-shell-close]")) {
      document.body.classList.remove("shell-open");
    }
  });
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape" && document.body) document.body.classList.remove("shell-open");
    // "/" jumps to the topbar search in every app (the kbd hint in .topbar-search)
    if (ev.key === "/" && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
      var a = document.activeElement;
      if (a && (/^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName) || a.isContentEditable)) return;
      if (document.querySelector("dialog[open]")) return;
      var input = document.querySelector(".topbar .topbar-search input");
      if (input) { ev.preventDefault(); input.focus(); if (input.select) input.select(); }
    }
  });
  // another tab changed the theme or the open apps
  root.addEventListener && root.addEventListener("storage", function (ev) {
    if (ev.key === MODE_KEY) paintMode();
  });

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})(typeof window !== "undefined" ? window : this);
