// Pure-function tests for static/shell.js. Run: node --test tests/
import { test } from "node:test";
import { equal, ok } from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { activeIndex, buildSidebar, summaryCards, resolveMode, nodeCard, ICONS } = require("../homelab_shell/static/shell.js");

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
test("every app is a top-level expandable row", () => {
  const h = buildSidebar(APPS, "certs", MENU);
  for (const a of APPS) ok(h.includes(`data-shell-expand="${a.key}"`), a.key);
  ok(h.includes('aria-expanded="true" aria-controls="nav-sub-certs"'));
  ok(h.includes('aria-expanded="false" aria-controls="nav-sub-docker"'));
});
test("home expands nothing and needs no menu", () => {
  const h = buildSidebar(APPS, "home", null);
  ok(!h.includes("menu unavailable")); ok(!h.includes("Certificates"));
  ok(h.includes('href="/"')); ok(h.includes('data-theme-choice="auto"'));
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
test("Dashboard comes first and is current on the shell's pages", () => {
  const h = buildSidebar(APPS, "home", null);
  ok(h.indexOf("Dashboard") < h.indexOf("Docker"));
  ok(/class="app-link top-link on" href="\/" aria-current="page"/.test(h));
  ok(!/top-link on/.test(buildSidebar(APPS, "certs", MENU)));
});
test("an app opened from elsewhere shows its fetched menu, unhighlighted", () => {
  const h = buildSidebar(APPS, "home", null, "/", { open: ["ipam"], menus: { ipam: IPAM_MENU } });
  ok(h.includes('href="/ipam/prefixes"')); ok(!h.includes('class="on"'));
});
test("an opened app still loading says so; a failed one links to the app", () => {
  ok(buildSidebar(APPS, "home", null, "/", { open: ["ipam"] }).includes("loading…"));
  const h = buildSidebar(APPS, "home", null, "/", { open: ["ipam"], menus: { ipam: null } });
  ok(h.includes("menu unavailable")); ok(h.includes('href="/ipam/"')); ok(h.includes("Open IPAM"));
});
test("the current app can be folded away", () => {
  const h = buildSidebar(APPS, "certs", MENU, "/certs/", { curFolded: true });
  ok(!h.includes("Certificates")); ok(h.includes('aria-expanded="false" aria-controls="nav-sub-certs"'));
});
test("settings show only for the current app", () => {
  ok(!buildSidebar(APPS, "home", null, "/", { open: ["certs"], menus: { certs: MENU } }).includes('href="/certs/settings"'));
});
test("the theme switch offers auto, light and dark", () => {
  const h = buildSidebar(APPS, "home", null);
  for (const m of ["auto", "light", "dark"]) ok(h.includes(`data-theme-choice="${m}"`), m);
});
test("resolveMode: a saved choice wins, auto follows the system", () => {
  equal(resolveMode("light", false), "light"); equal(resolveMode("dark", true), "dark");
  equal(resolveMode(null, true), "light"); equal(resolveMode("auto", false), "dark"); equal(resolveMode("bogus", true), "light");
});
test("nodeCard shows cpu, memory and load, flags trouble and escapes", () => {
  const n = { Hostname: "docker-01", Status: "Ready", Availability: "Active", ManagerStatus: "Leader",
              metrics: { cpu_used_pct: 14.8, mem_used_pct: 91.2, load1: 2.77, uptime_s: 5800000, mem_total_gb: 5.8 } };
  const h = nodeCard(n);
  ok(h.includes("docker-01")); ok(h.includes("leader")); ok(h.includes("14.8")); ok(h.includes("2.77")); ok(h.includes("of 5.8 GB"));
  ok(h.includes('hl-stat crit')); ok(h.includes("up 67d"));
  const bad = nodeCard({ Hostname: "<x>", Status: "Down", Availability: "Active", metrics: { error: "no known IP" } });
  ok(bad.includes("hl-node down")); ok(bad.includes(">node down<")); ok(!bad.includes("<x>"));
  const noip = nodeCard({ Hostname: "y", Status: "Ready", Availability: "Active", metrics: { error: "no known IP" } });
  ok(noip.includes("no known IP for this node"));
  const gone = nodeCard({ Hostname: "z", Status: "Ready", Availability: "Active", metrics: { error: "timed out" } });
  ok(gone.includes("metrics unreachable"));
});
test("ICONS covers the top level, certs, ipam and stackctl names", () => {
  for (const k of ["docker", "cert", "ipam", "all", "internal", "dmz", "home", "box", "radar", "plus", "import", "clock", "gear", "moon",
                   "layers", "grid", "vlan", "range", "pin", "vm", "plug", "doc", "code", "dashboard", "overview", "sun", "auto"]) ok(ICONS[k], k);
});
