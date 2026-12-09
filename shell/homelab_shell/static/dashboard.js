/* The dashboard (/): the clock line, the Docker node widgets and the launcher (status dots, pins, collapsible
   sections, search, "down only", arrow keys). The apps' status-bar segments are filled by shell.js (#shell-overview).
   Node data: stackctl's GET /docker/api/nodes/<cluster>, one status-bar segment per cluster. Status: /shell/api/status. */
(() => {
  "use strict";
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const store = {
    get(k, d) { try { const v = localStorage.getItem(k); return v === null ? d : JSON.parse(v); } catch (e) { return d; } },
    set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* private window */ } },
  };
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));


  // ---- Docker nodes ----
  const NODE_POLL_MS = 20000;
  // a cluster segment: "ready/total", then who is down or the busiest node; every node's numbers in the tooltip
  const pctText = (v, approx) => (v === null || v === undefined ? "–" : `${approx}${Math.round(v)}%`);
  const isReady = (n) => n.Status === "Ready" && n.Availability === "Active";
  const shortName = (h) => String(h ?? "?").replace(/^docker-(dmz-)?/, "");
  function nodeLine(n) {
    const m = n.metrics || {};
    const approx = m.approx ? "~" : "";
    const up = window.homelabUptime ? window.homelabUptime(m.uptime_s) : "";
    return [
      String(n.Hostname ?? "") + (n.ManagerStatus === "Leader" ? " (leader)" : ""),
      isReady(n) ? "" : String(n.Status !== "Ready" ? n.Status : n.Availability).toLowerCase(),
      m.error ? "no metrics" :
        `CPU ${pctText(m.cpu_used_pct, approx)}, memory ${pctText(m.mem_used_pct, approx)}${m.mem_total_gb ? ` of ${m.mem_total_gb} GB` : ""}, load ${m.load1 ?? "–"}`,
      up ? `up ${up}` : "",
    ].filter(Boolean).join(" · ");
  }
  function clusterValue(nodes) {
    const ready = nodes.filter(isReady);
    const down = nodes.filter((n) => !isReady(n));
    let detail = "ready";
    if (down.length) {
      detail += ` · <span class="shell-sum due">${esc(down.map((n) => shortName(n.Hostname)).join(", "))} down</span>`;
    } else {
      // busiest: the node with the highest of its CPU and memory use
      let best = null;
      for (const n of ready) {
        const m = n.metrics || {};
        for (const [k, v] of [["CPU", m.cpu_used_pct], ["memory", m.mem_used_pct]]) {
          if (v !== null && v !== undefined && (!best || v > best.v)) best = { v, k, n, approx: m.approx ? "~" : "" };
        }
      }
      if (best) {
        const lvl = best.v >= 90 ? " due" : best.v >= 75 ? " warn" : "";
        detail += ` · busiest <span class="shell-sum${lvl}"><b>${esc(pctText(best.v, best.approx))}</b></span> <span class="nocase">${best.k}</span> on ${esc(shortName(best.n.Hostname))}`;
      }
    }
    const lvl = down.length ? "due" : "ok";
    return `<b class="seg-num ${lvl}">${ready.length}/${nodes.length}</b> ${detail}`;
  }
  async function refreshCluster(box) {
    const c = box.dataset.cluster;
    const val = $(".cval", box);
    try {
      const r = await fetch(`/docker/api/nodes/${c}`, { headers: { Accept: "application/json" }, signal: AbortSignal.timeout ? AbortSignal.timeout(15000) : undefined });
      const data = await r.json().catch(() => ({}));
      if (!Array.isArray(data.nodes)) throw new Error(data.error || `HTTP ${r.status}`);
      const nodes = [...data.nodes].sort((a, b) => String(a.Hostname).localeCompare(String(b.Hostname)));
      val.innerHTML = nodes.length ? clusterValue(nodes) : '<span class="meta">no nodes</span>';
      box.title = nodes.map(nodeLine).join("\n");
      box.classList.remove("stale");
    } catch (e) {
      // keep the last good value, dimmed; with none, say why
      if ($(".seg-num", val)) { box.classList.add("stale"); box.title = `unreachable, showing last known: ${e.message || e}`; }
      else { val.innerHTML = '<span class="meta err">unreachable</span>'; box.title = String(e.message || e); }
    }
  }
  const clusters = $$(".cluster[data-cluster]");
  const pollNodes = () => { if (!document.hidden) clusters.forEach(refreshCluster); };
  pollNodes();
  setInterval(pollNodes, NODE_POLL_MS);
  document.addEventListener("visibilitychange", pollNodes);

  // ---- launcher: collapse ----
  const sectionsAll = () => $$("#sec-launch .lsec");
  const collapsed = new Set(store.get("homelab-collapsed", []));
  sectionsAll().forEach((sec) => {
    const btn = $(".lsec-toggle", sec);
    const set = (c) => { sec.classList.toggle("collapsed", c); btn.setAttribute("aria-expanded", String(!c)); };
    set(collapsed.has(sec.dataset.key));
    btn.addEventListener("click", () => {
      const c = !sec.classList.contains("collapsed");
      set(c);
      if (c) collapsed.add(sec.dataset.key); else collapsed.delete(sec.dataset.key);
      store.set("homelab-collapsed", [...collapsed]);
    });
  });

  // ---- launcher: pins ----
  const pinnedSec = $("#pinned");
  const pinnedGrid = $(".tiles", pinnedSec);
  const originals = new Map($$(".lsec:not(#pinned) .tile-cell").map((c) => [c.dataset.id, c]));
  let pins = store.get("homelab-pins", []).filter((id) => originals.has(id));

  function renderPins() {
    pinnedGrid.innerHTML = "";
    pins.forEach((id) => { const clone = originals.get(id).cloneNode(true); clone.dataset.clone = "1"; pinnedGrid.appendChild(clone); });
    $$(".tile-cell").forEach((c) => {
      const on = pins.includes(c.dataset.id);
      c.classList.toggle("pinned", on);
      const b = $(".tpin", c), name = $(".tname", c).textContent;
      b.setAttribute("aria-label", (on ? "Unpin " : "Pin ") + name);
      b.title = on ? "Unpin" : "Pin to top";
    });
    $(".count", pinnedSec).textContent = pins.length;
    pinnedSec.hidden = pins.length === 0;
    paint();
    filter();
  }
  document.addEventListener("click", (e) => {
    const b = e.target.closest(".tpin");
    if (!b) return;
    const id = b.closest(".tile-cell").dataset.id;
    pins = pins.includes(id) ? pins.filter((p) => p !== id) : [...pins, id];
    store.set("homelab-pins", pins);
    renderPins();
  });

  // ---- launcher: status ----
  let status = { checked: 0, every: 60, apps: {} };
  const healthBtn = $("#health");
  const describe = (s) => {
    if (!s) return "Not checked yet";
    if (s.state === "unknown") return "Not checked";
    if (s.state === "down") return s.code ? `Down (HTTP ${s.code})` : "Down (no answer)";
    return `Up · HTTP ${s.code} · ${s.ms} ms`;
  };
  function paint() {
    $$(".tile-cell").forEach((c) => {
      const s = status.apps[c.dataset.id];
      c.dataset.state = s ? s.state : "unknown";
      $(".sdot", c).title = describe(s);
    });
    const ids = [...originals.keys()];
    const checked = ids.filter((id) => status.apps[id] && status.apps[id].state !== "unknown");
    const down = checked.filter((id) => status.apps[id].state === "down");
    const text = $("#health-text"), dot = $("#health-dot");
    if (!status.checked) {
      text.textContent = `Checking ${ids.length} apps…`;
      dot.style.cssText = "";
    } else {
      text.innerHTML = `${checked.length - down.length} of ${checked.length} up` + (down.length ? ` · <span class="bad">${down.length} down</span>` : "");
      dot.style.cssText = `opacity:1;background:var(${down.length ? "--error" : "--ok"})`;
    }
    sectionsAll().forEach((sec) => {
      const n = $$(".tile-cell", sec).filter((c) => c.dataset.state === "down").length;
      const el = $(".downs", sec);
      el.textContent = `${n} down`;
      el.classList.toggle("show", n > 0);
    });
    ago();
  }
  function ago() {
    const el = $("#health-ago");
    if (!status.checked) { el.textContent = ""; return; }
    const s = Math.max(0, Math.round(Date.now() / 1000 - status.checked));
    el.textContent = s < 60 ? `· ${s}s ago` : `· ${Math.round(s / 60)} min ago`;
  }
  async function poll() {
    if (document.hidden) return;
    try {
      const r = await fetch("/shell/api/status", { cache: "no-store" });
      if (r.ok) { status = await r.json(); paint(); if (downOnly) filter(); }
    } catch (e) { /* next round */ }
  }
  poll();
  setInterval(poll, 15000);
  setInterval(ago, 5000);

  // ---- launcher: search and "down only" ----
  const q = $("#q");
  const empty = $("#empty");
  let downOnly = false;
  healthBtn.addEventListener("click", () => { downOnly = !downOnly; healthBtn.setAttribute("aria-pressed", String(downOnly)); filter(); });
  function filter() {
    const raw = q.value.trim().toLowerCase();
    // "vlan 10", "dmz", "wan": match the network exactly, so VLAN 10 doesn't also hit VLAN 100
    const netQuery = /^(vlan\s*\d+|dmz|wan)$/.test(raw) ? raw.replace(/\s+/g, "") : null;
    const terms = netQuery ? [] : raw.split(/\s+/).filter(Boolean);
    const narrowing = raw.length > 0 || downOnly;
    let any = false;
    sectionsAll().forEach((sec) => {
      if (sec === pinnedSec) { sec.hidden = narrowing || pins.length === 0; return; }
      let hits = 0;
      $$(".tile-cell", sec).forEach((c) => {
        const ok = (netQuery ? c.dataset.net === netQuery : terms.every((t) => c.dataset.search.includes(t))) && (!downOnly || c.dataset.state === "down");
        c.hidden = !ok;
        if (ok) hits++;
      });
      sec.hidden = hits === 0;
      if (narrowing && hits) sec.classList.remove("collapsed");
      else if (!narrowing) sec.classList.toggle("collapsed", collapsed.has(sec.dataset.key));
      if (hits) any = true;
    });
    empty.classList.toggle("show", !any);
    $("#empty-extra").textContent = downOnly && !raw ? "Every checked app is up." : "";
    // while searching, the launcher is what matters: the other sections step aside
    $("#sec-glance").hidden = narrowing;
  }
  q.addEventListener("input", filter);

  // ---- keyboard: / to search, Enter opens the first hit, arrows move between tiles ----
  const visibleTiles = () => $$("#sec-launch .lsec:not([hidden]):not(.collapsed) .tile-cell:not([hidden]) a.tile");
  const move = (from, dir) => {
    const tiles = visibleTiles();
    if (!tiles.length) return;
    const i = tiles.indexOf(from);
    if (i < 0) { tiles[0].focus(); return; }
    if (dir === "left") return tiles[Math.max(0, i - 1)].focus();
    if (dir === "right") return tiles[Math.min(tiles.length - 1, i + 1)].focus();
    const r0 = from.getBoundingClientRect();
    const cx = r0.left + r0.width / 2;
    const cands = tiles.filter((t) => { const r = t.getBoundingClientRect(); return dir === "down" ? r.top > r0.top + 4 : r.top < r0.top - 4; });
    if (!cands.length) { if (dir === "up") q.focus(); return; }
    const tops = cands.map((t) => t.getBoundingClientRect().top);
    const rowTop = dir === "down" ? Math.min(...tops) : Math.max(...tops);
    const row = cands.filter((t) => Math.abs(t.getBoundingClientRect().top - rowTop) < 4);
    row.sort((a, b) => {
      const ra = a.getBoundingClientRect(), rb = b.getBoundingClientRect();
      return Math.abs(ra.left + ra.width / 2 - cx) - Math.abs(rb.left + rb.width / 2 - cx);
    });
    row[0].focus();
    row[0].scrollIntoView({ block: "nearest" });
  };
  document.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const a = document.activeElement;
    const typing = a && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName);
    if (e.key === "/" && !typing) { e.preventDefault(); q.focus(); q.select(); return; }
    if (e.key === "Escape") {
      if (q.value || downOnly) { q.value = ""; downOnly = false; healthBtn.setAttribute("aria-pressed", "false"); filter(); }
      if (a && a.blur) a.blur();
      return;
    }
    if (a === q) {
      if (e.key === "Enter") { const t = visibleTiles()[0]; if (t) window.open(t.href, "_blank", "noopener"); }
      if (e.key === "ArrowDown") { e.preventDefault(); const t = visibleTiles()[0]; if (t) t.focus(); }
      return;
    }
    const dirs = { ArrowLeft: "left", ArrowRight: "right", ArrowUp: "up", ArrowDown: "down" };
    if (dirs[e.key] && a && a.classList && a.classList.contains("tile")) { e.preventDefault(); move(a, dirs[e.key]); }
  });

  renderPins();
})();
