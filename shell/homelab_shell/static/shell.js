/* homelab shell: the sidebar every app shares, the dark/light switch, the small-screen drawer and the overview cards.
   Loaded synchronously in <head> by every page (see AGENTS.md, "The page skeleton"); the server prepends
   `window.HOMELAB_APPS = [...]` (apps.yml) as the first line. The pure functions (activeIndex, buildSidebar,
   summaryCards, ICONS) don't touch the DOM and are exported for node's tests. */
(function (root) {
  "use strict";

  var MODE_KEY = "homelab-mode";

  /* SVG path data, 24x24, stroked. certs' and ipam's nav_icons, plus the top level and stackctl's views. */
  var ICONS = {
    // top level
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
    moon: '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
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
    all: '<rect x="3" y="3" width="7.5" height="7.5" rx="1.5"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="1.5"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="1.5"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="1.5"/>',
    internal: '<path d="M12 3 4 6v6c0 4.5 3.4 8.2 8 9 4.6-.8 8-4.5 8-9V6z"/>',
    dmz: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z"/>',
    activity: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
    deploy: '<path d="M12 15V3"/><path d="m7 8 5-5 5 5"/><path d="M4 21h16"/>'
  };

  function esc(v) {
    return String(v === null || v === undefined ? "" : v)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function icon(name) {
    return '<svg viewBox="0 0 24 24" aria-hidden="true">' + (ICONS[name] || ICONS.box) + "</svg>";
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

  /* The sidebar's HTML: the brand, every app as a top-level link, the current app expanded with its menu, the foot.
     currentKey "home" (the shell's own pages) expands nothing. pathname is optional (fallback highlighting). */
  function buildSidebar(apps, currentKey, menu, pathname) {
    apps = apps || [];
    var settings = menu && menu.settings;
    var settingsOn = !!(settings && (settings.active ||
      (pathname && settings.url && String(pathname).indexOf(settings.url) === 0 && !(menu.items || []).some(function (x) { return x && x.active; }))));
    var h = '<div class="side-top"><a class="brand" href="/"><span class="logo">HL</span><span>homelab<small>home.vinscak.net</small></span></a></div>';
    h += '<nav class="nav" aria-label="Apps">';
    apps.forEach(function (app) {
      var cur = app.key === currentKey;
      h += '<div class="nav-app' + (cur ? " open" : "") + '">';
      h += '<a class="app-link' + (cur ? " cur" : "") + '" href="' + esc(app.prefix) + '">' + icon(app.icon) +
        '<span class="t">' + esc(app.label) + "</span></a>";
      if (cur) {
        h += '<div class="nav-sub">';
        if (!menu) {
          h += '<div class="nav-empty">menu unavailable</div>';
        } else {
          var items = menu.items || [];
          var on = settingsOn ? -1 : activeIndex(items, pathname);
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
        }
        h += "</div>";
      }
      h += "</div>";
    });
    h += "</nav>";
    h += '<div class="side-foot">';
    if (settings) {
      h += '<a href="' + esc(settings.url) + '"' + (settingsOn ? ' class="on" aria-current="page"' : "") + ">" +
        icon(settings.icon || "gear") + esc(settings.label || "Settings") + "</a>";
    }
    h += '<button type="button" data-theme-toggle>' + icon("moon") + "Dark / light</button>";
    h += "</div>";
    return h;
  }

  /* The overview's cards: one per app, from Promise.allSettled over the apps' /api/menu fetches (same order as apps).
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

  var api = { activeIndex: activeIndex, buildSidebar: buildSidebar, summaryCards: summaryCards, ICONS: ICONS };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  if (typeof document === "undefined") return;

  /* ---------- browser only from here ---------- */
  // plain assignments (configurable), so an app's own top-level `const` of the same name can't collide
  root.activeIndex = activeIndex; root.buildSidebar = buildSidebar; root.summaryCards = summaryCards; root.ICONS = ICONS;

  var html = document.documentElement;

  // theme before first paint: the saved choice, else the system setting
  (function () {
    var m = null;
    try { m = localStorage.getItem(MODE_KEY); } catch (e) { /* storage blocked */ }
    if (m !== "light" && m !== "dark") m = root.matchMedia && root.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    html.setAttribute("data-mode", m);
  })();

  function readMenu() {
    var el = document.getElementById("shell-menu");
    if (!el) return null;
    try { return JSON.parse(el.textContent); } catch (e) { return null; }
  }

  function start() {
    var apps = root.HOMELAB_APPS || [];
    var key = (document.body && document.body.getAttribute("data-shell-app")) || "home";
    var side = document.getElementById("shell-side");
    if (side) side.innerHTML = buildSidebar(apps, key, key === "home" ? null : readMenu(), root.location.pathname);

    var overview = document.getElementById("shell-overview");
    if (overview && root.Promise && root.fetch) {
      Promise.allSettled(apps.map(function (a) {
        return fetch(a.menu, { headers: { Accept: "application/json" }, signal: (AbortSignal.timeout ? AbortSignal.timeout(8000) : undefined) })
          .then(function (r) { return r.ok ? r.json() : Promise.reject(new Error(String(r.status))); });
      })).then(function (results) { overview.innerHTML = summaryCards(apps, results); });
    }
  }

  // one delegated listener, so buttons rendered later (the sidebar's own) work too
  document.addEventListener("click", function (ev) {
    var t = ev.target && ev.target.closest ? ev.target : null;
    if (!t) return;
    if (t.closest("[data-theme-toggle]")) {
      var next = html.getAttribute("data-mode") === "light" ? "dark" : "light";
      html.setAttribute("data-mode", next);
      try { localStorage.setItem(MODE_KEY, next); } catch (e) { /* private window: just this page */ }
    } else if (t.closest("[data-shell-toggle]")) {
      document.body.classList.toggle("shell-open");
    } else if (t.closest("[data-shell-close]")) {
      document.body.classList.remove("shell-open");
    }
  });
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape" && document.body) document.body.classList.remove("shell-open");
  });

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})(typeof window !== "undefined" ? window : this);
