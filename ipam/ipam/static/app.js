// Small progressive enhancements. Every page works without this file.
(() => {
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  // toasts: dismiss on click, fade out the happy ones after a while
  $$(".toast").forEach((t) => {
    t.querySelector(".x")?.addEventListener("click", () => t.remove());
    if (t.classList.contains("ok")) setTimeout(() => t.remove(), 6000);
  });

  // lists: the Columns picker hides table columns, remembered per browser and per list
  const colBox = document.querySelector("[data-columns]");
  const colKey = colBox && "ipam-hidden-columns:" + (colBox.dataset.columnsKey || location.pathname);
  let hidden = [];
  if (colBox) { try { hidden = JSON.parse(localStorage.getItem(colKey) || "[]"); } catch (e) { hidden = []; } }
  const applyColumns = () => {
    if (!colBox) return;
    $$("[data-col]").forEach((el) => el.toggleAttribute("hidden", hidden.includes(el.dataset.col)));
    $$("[data-col-toggle]", colBox).forEach((cb) => { cb.checked = !hidden.includes(cb.dataset.colToggle); });
  };
  if (colBox) {
    $$("[data-col-toggle]", colBox).forEach((cb) => cb.addEventListener("change", () => {
      hidden = hidden.filter((k) => k !== cb.dataset.colToggle);
      if (!cb.checked) hidden.push(cb.dataset.colToggle);
      try { localStorage.setItem(colKey, JSON.stringify(hidden)); } catch (e) { /* just this page */ }
      applyColumns();
    }));
    applyColumns();
  }

  // lists: search as you type (and filter dropdowns apply on change). The page is fetched with the same query
  // the form would submit and only the results ([data-results]) are swapped, so focus stays in the box and the
  // URL stays shareable. Without JS the Apply button still submits the form.
  const live = document.querySelector("form[data-live]");
  if (live) {
    let timer = null, ctrl = null;
    const run = async () => {
      const params = new URLSearchParams(new FormData(live));
      for (const [k, v] of [...params.entries()]) if (!v) params.delete(k);
      params.delete("page");  // a new search starts on page 1
      const url = live.getAttribute("action") + (params.toString() ? "?" + params : "");
      if (ctrl) ctrl.abort();
      ctrl = new AbortController();
      try {
        const r = await fetch(url, { signal: ctrl.signal, headers: { "X-Requested-With": "fetch" } });
        if (!r.ok) return;
        const doc = new DOMParser().parseFromString(await r.text(), "text/html");
        const cur = document.querySelector("[data-results]"), next = doc.querySelector("[data-results]");
        if (!cur || !next) return;
        cur.replaceWith(next);
        applyColumns();
        history.replaceState(null, "", url);
      } catch (e) { /* aborted by the next keystroke, or offline: the old results stay */ }
    };
    const q = live.querySelector('input[name="q"]');
    if (q) q.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(run, 160); });
    $$("select", live).forEach((sel) => sel.addEventListener("change", run));
    live.addEventListener("submit", (ev) => { ev.preventDefault(); clearTimeout(timer); run(); });
  }

  // prefix map: a cell click loads that address's card beside the map
  const root = document.querySelector('meta[name="app-root"]')?.content || "";
  const card = document.getElementById("addr-card");
  $$(".map .cell:not([disabled])").forEach((cell) => cell.addEventListener("click", async () => {
    $$(".map .cell.on").forEach((c) => c.classList.remove("on"));
    cell.classList.add("on");
    if (!card) return;
    try {
      const r = await fetch(`${root}/addr/${cell.dataset.host}?fragment=1`, { headers: { "X-Requested-With": "fetch" } });
      card.innerHTML = r.ok ? await r.text() : `<p class="muted">Couldn't load ${cell.dataset.host}.</p>`;
    } catch (e) { card.innerHTML = `<p class="muted">Couldn't load ${cell.dataset.host}.</p>`; }
  }));
})();
