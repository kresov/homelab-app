// Pure-function tests for static/shell.js. Run: node --test tests/
import { test } from "node:test";
import { equal, ok } from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { activeIndex, buildSidebar, summaryCards, ICONS } = require("../homelab_shell/static/shell.js");

const APPS = [
  { key: "docker", label: "Docker", icon: "docker", prefix: "/docker/", menu: "/docker/api/menu" },
  { key: "certs", label: "Certs", icon: "cert", prefix: "/certs/", menu: "/certs/api/menu" },
  { key: "ipam", label: "IPAM", icon: "ipam", prefix: "/ipam/", menu: "/ipam/api/menu" },
];
const MENU = {
  app: "certs",
  items: [
    { group: null, label: "Overview", url: "/certs/", icon: "home", active: false, badge: null, badge_class: "" },
    { group: "Inventory", label: "Certificates", url: "/certs/certificates", icon: "cert", active: true, badge: 3, badge_class: "warn" },
  ],
  settings: { label: "Settings", url: "/certs/settings", icon: "gear", active: false },
  summary: [{ label: "Expiring", value: 3, level: "warn" }],
};
const DOCKER_MENU = {
  app: "docker", items: [{ group: null, label: "All clusters", url: "/docker/", icon: "all", active: false, badge: null, badge_class: "" }],
  settings: null, summary: [{ label: "Queue", value: 0, level: "ok" }],
};
const IPAM_MENU = {
  app: "ipam", items: [{ group: null, label: "Prefixes", url: "/ipam/prefixes", icon: "layers", active: false, badge: null, badge_class: "" }],
  settings: { label: "Settings", url: "/ipam/settings", icon: "gear", active: false }, summary: [{ label: "Free", value: 12, level: "muted" }],
};

// --- from the brief ---
test("activeIndex prefers the active flag", () => equal(activeIndex([{url:"/certs/"},{url:"/certs/issue",active:true}], "/certs/"), 1));
test("activeIndex falls back to longest prefix", () => equal(activeIndex([{url:"/ipam/"},{url:"/ipam/prefixes"}], "/ipam/prefixes/3"), 1));
test("only the current app expands", () => { const h = buildSidebar(APPS, "certs", MENU); ok(h.includes("Certificates")); ok(!h.includes("Prefixes")); });
test("missing menu says so", () => ok(buildSidebar(APPS, "certs", null).includes("menu unavailable")));
test("a down app shows unavailable, others still render", () => {
  const h = summaryCards(APPS, [{status:"fulfilled", value: DOCKER_MENU}, {status:"rejected"}, {status:"fulfilled", value: IPAM_MENU}]);
  ok(h.includes("unavailable")); ok(h.includes("Queue"));
});

// --- beyond the brief ---
test("activeIndex returns -1 when nothing matches", () => equal(activeIndex([{url:"/ipam/prefixes"}], "/certs/"), -1));
test("every app is a top-level link", () => {
  const h = buildSidebar(APPS, "certs", MENU);
  for (const a of APPS) ok(h.includes(`href="${a.prefix}"`), a.key);
});
test("home expands nothing and needs no menu", () => {
  const h = buildSidebar(APPS, "home", null);
  ok(!h.includes("menu unavailable")); ok(!h.includes("Certificates"));
  ok(h.includes('href="/"')); ok(h.includes("data-theme-toggle"));
});
test("badges, group labels and settings render for the current app", () => {
  const h = buildSidebar(APPS, "certs", MENU);
  ok(h.includes('<b class="warn">3</b>')); ok(h.includes("Inventory")); ok(h.includes('href="/certs/settings"'));
  ok(h.includes('aria-current="page"'));
});
test("text is escaped", () => {
  const evil = { ...MENU, items: [{ group: "<g>", label: "<img src=x onerror=alert(1)>", url: '/x" onclick="y', icon: "home", active: false, badge: "<b>", badge_class: '"x' }] };
  const h = buildSidebar(APPS, "certs", evil);
  ok(!h.includes("<img")); ok(!h.includes('" onclick="')); ok(h.includes("&lt;img"));
  const c = summaryCards([{ key: "a", label: "<A>", icon: "x", prefix: "/a/", menu: "/a/api/menu" }], [{ status: "fulfilled", value: { summary: [{ label: "<s>", value: "<v>", level: "ok" }] } }]);
  ok(!c.includes("<A>")); ok(!c.includes("<s>")); ok(!c.includes("<v>"));
});
test("a non-ok fulfilled value counts as unavailable", () => {
  const h = summaryCards(APPS.slice(0, 1), [{ status: "fulfilled", value: null }]);
  ok(h.includes("unavailable"));
});
test("summaryCards gives one card per app", () => {
  const h = summaryCards(APPS, [{status:"fulfilled", value: DOCKER_MENU}, {status:"fulfilled", value: MENU}, {status:"fulfilled", value: IPAM_MENU}]);
  equal(h.split('class="kpi shell-card').length - 1, 3);
});
test("ICONS covers the top level, certs, ipam and stackctl names", () => {
  for (const k of ["docker", "cert", "ipam", "all", "internal", "dmz", "home", "box", "radar", "plus", "import", "clock", "gear", "moon",
                   "layers", "grid", "vlan", "range", "pin", "vm", "plug", "doc", "code"]) ok(ICONS[k], k);
});
