// Small progressive enhancements. Every page works without this file.
(() => {
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  // toasts: dismiss on click, fade out the happy ones after a while
  $$(".toast").forEach((t) => {
    t.querySelector(".x")?.addEventListener("click", () => t.remove());
    if (t.classList.contains("ok")) setTimeout(() => t.remove(), 6000);
  });

  // dark / light skin: remembered per browser (the page sets it before paint, see base.html)
  $$("[data-theme-toggle]").forEach((b) => b.addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-mode") === "light" ? "dark" : "light";
    document.documentElement.setAttribute("data-mode", next);
    try { localStorage.setItem("ipam-mode", next); } catch (e) { /* private window: just this page */ }
  }));

  // small screens: the sidebar is a drawer
  $$("[data-nav-toggle]").forEach((b) => b.addEventListener("click", () => document.body.classList.toggle("nav-open")));
  $$("[data-nav-close]").forEach((b) => b.addEventListener("click", () => document.body.classList.remove("nav-open")));
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") document.body.classList.remove("nav-open"); });

  // lists: the Columns picker hides table columns, remembered per browser and per list
  const colBox = document.querySelector("[data-columns]");
  if (colBox) {
    const key = "ipam-hidden-columns:" + (colBox.dataset.columnsKey || location.pathname);
    let hidden = [];
    try { hidden = JSON.parse(localStorage.getItem(key) || "[]"); } catch (e) { hidden = []; }
    const apply = () => {
      $$("[data-col]").forEach((el) => el.toggleAttribute("hidden", hidden.includes(el.dataset.col)));
      $$("[data-col-toggle]", colBox).forEach((cb) => { cb.checked = !hidden.includes(cb.dataset.colToggle); });
    };
    $$("[data-col-toggle]", colBox).forEach((cb) => cb.addEventListener("change", () => {
      hidden = hidden.filter((k) => k !== cb.dataset.colToggle);
      if (!cb.checked) hidden.push(cb.dataset.colToggle);
      try { localStorage.setItem(key, JSON.stringify(hidden)); } catch (e) { /* just this page */ }
      apply();
    }));
    apply();
  }

  // prefix map: a cell click loads that address's card beside the map
  const card = document.getElementById("addr-card");
  $$(".map .cell:not([disabled])").forEach((cell) => cell.addEventListener("click", async () => {
    $$(".map .cell.on").forEach((c) => c.classList.remove("on"));
    cell.classList.add("on");
    if (!card) return;
    try {
      const r = await fetch(`/addr/${cell.dataset.host}?fragment=1`, { headers: { "X-Requested-With": "fetch" } });
      card.innerHTML = r.ok ? await r.text() : `<p class="muted">Couldn't load ${cell.dataset.host}.</p>`;
    } catch (e) { card.innerHTML = `<p class="muted">Couldn't load ${cell.dataset.host}.</p>`; }
  }));
})();
