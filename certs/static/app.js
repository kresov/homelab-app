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
    try { localStorage.setItem("certs-mode", next); } catch (e) { /* private window: just this page */ }
  }));

  // small screens: the sidebar is a drawer
  $$("[data-nav-toggle]").forEach((b) => b.addEventListener("click", () => document.body.classList.toggle("nav-open")));
  $$("[data-nav-close]").forEach((b) => b.addEventListener("click", () => document.body.classList.remove("nav-open")));
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") document.body.classList.remove("nav-open"); });
})();
