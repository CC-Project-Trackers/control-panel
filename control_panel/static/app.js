// Mac Control Panel. Everything shown comes from files on this Mac, so it is only ever inserted as text, never as HTML.

const KEY = "mac-control-panel-key";
const opened = new URLSearchParams(location.hash.slice(1)), word = opened.get("open");      // the app's own window gets the key, a browser gets a word that works once
if (!sessionStorage.getItem(KEY) && localStorage.getItem(KEY)) sessionStorage.setItem(KEY, localStorage.getItem(KEY));          // a page that was open during the update from 0.10 or earlier
localStorage.removeItem(KEY);                                    // those kept it there for good
if (opened.get("key")) sessionStorage.setItem(KEY, opened.get("key"));
if (opened.get("key") || word) { const page = opened.get("page"); history.replaceState(null, "", "/#/" + (/^[a-z]+$/.test(page || "") ? page : "overview")); }

// The same page runs on Ubuntu, where the server marks it. Only words and a few parts differ.
const LINUX = document.documentElement.dataset.system === "linux";
const PC = LINUX ? "computer" : "Mac", PANEL = LINUX ? "Control Panel" : "Mac Control Panel", KEYSTORE = LINUX ? "password store" : "Keychain";

const SHORT = { "claude-code": "Claude Code", "claude-desktop": "Claude Desktop", codex: "Codex / ChatGPT", cursor: "Grok Build", grok: "Grok CLI",
  antigravity: "Anti­gravity", vscode: "VS Code", opencode: "Open­Code", perplexity: "Perplexity", buzz: "Buzz", xcode: "Xcode", "gemini-cli": "Gemini CLI", factory: "Factory", kiro: "Kiro", codestudio: "CodeStudio" };
const PAGES = {
  skills: { title: "Skills", kinds: ["skill"], group: "ai", matrix: true, about: "Instructions your AI apps load. Each row is one skill, however many copies it has." },
  mcp: { title: "MCP servers", kinds: ["mcp"], group: "ai", matrix: true, about: "Tools and data your AI apps can connect to. Keys and tokens are never shown." },
  plugins: { title: "Plugins", kinds: ["plugin"], group: "ai", matrix: true, about: "Bundles that add skills, servers, commands and hooks to one app." },
  agents: { title: "Agents and commands", kinds: ["agent", "command"], group: "ai", matrix: true, about: "Specialist agents and slash commands saved as files." },
  rules: { title: "Rules and hooks", kinds: ["rule", "hook"], group: "ai", matrix: true, about: "Standing instructions, and commands that apps run by themselves. Hooks are view-only in this version." },
  extensions: { title: "Editor extensions", kinds: ["extension"], group: "ai", matrix: true, about: "Installed in VS Code, Grok Build and Antigravity." },
  connectors: { title: "Claude connectors", kinds: ["connector"], group: "ai", about: "Connected in your Claude account at the last rescan. Change them on claude.ai, then press Rescan." },
  homebrew: { title: "Homebrew", kinds: ["brew"], group: "dev", about: "Command-line packages and casks installed with Homebrew." },
  node: { title: "npm, pnpm, Bun", kinds: ["node"], group: "dev", about: `JavaScript packages installed for the whole ${PC}.` },
  python: { title: "Python", kinds: ["python"], group: "dev", about: "Tools installed with uv and pipx, and the packages in Homebrew’s Python." },
  tools: { title: "Command line tools", kinds: ["tool", "brew", "node", "python", "apt"], group: "dev", cli: true, about: `Everything you can type in a Terminal on this ${PC}, however it was installed. ${LINUX ? "Ubuntu" : "macOS"}’s own commands are left out: they come and go with ${LINUX ? "Ubuntu" : "macOS"}.` },
  macapps: { title: "Mac apps", kinds: ["macapp"], group: "mac", about: "Regular apps in your Applications folders, where each one came from and when you last opened it." },
};
if (LINUX) {
  PAGES.macapps = { title: "Apps", kinds: ["macapp"], group: "mac", about: "The apps in your menu, and where each one came from: apt, Snap, Flatpak or one downloaded file." };
  const { homebrew, node, python, tools, macapps } = PAGES;
  for (const name of ["homebrew", "node", "python", "tools", "macapps"]) delete PAGES[name];
  Object.assign(PAGES, { apt: { title: "Ubuntu packages", kinds: ["apt"], group: "dev", about: "Command-line programs installed with apt on top of what Ubuntu needs itself. Ubuntu’s own parts are left out here; Full inventory has them." }, node,
    python: { ...python, about: "Tools installed with uv and pipx." }, homebrew, macapps, tools: { ...tools, kinds: [...tools.kinds, "macapp"] } });
}
const KIND = { skill: "Skill", mcp: "MCP server", plugin: "Plugin", agent: "Agent", command: "Command", rule: "Rule", hook: "Hook", extension: "Extension", connector: "Connector", brew: "Homebrew", node: "npm", python: "Python", tool: "Command", macapp: LINUX ? "App" : "Mac app", apt: "Ubuntu package" };
const pageOf = kind => Object.keys(PAGES).find(p => PAGES[p].kinds.includes(kind));

const RELEASE = "0.12.0";         // the page and the program behind it have to match
const state = { ask: null, asked: "", clean: null, group: 0, points: null, point: null, pointTicks: null, side: new Set(), ticks: new Set(), routine: new Set(), kind: "", lately: "idle", mineToo: true, by: "", checking: false, data: null, route: "overview", arg: "", text: "", view: "yours", scope: "all", app: "", older: false, deps: false, open: null, activity: [], library: null, libraryText: "", libraryDomain: "" };

// ------------------------------------------------------------------ small helpers
function h(tag, props = {}, ...children) {
  const [name, ...classes] = tag.split(".");
  const node = document.createElement(name || "div");
  if (classes.length) node.className = classes.join(" ");
  if (name === "input" || name === "textarea") for (const [key, off] of [["autocapitalize", "off"], ["autocorrect", "off"], ["spellcheck", "false"]]) node.setAttribute(key, off);   // names and commands stay as typed
  for (const [key, value] of Object.entries(props || {})) {
    if (value == null || value === false) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key in node && !key.startsWith("aria") && key !== "list") node[key] = value;
    else node.setAttribute(key, value === true ? "" : value);
  }
  node.append(...children.flat(9).filter(c => c != null && c !== false && c !== "").map(c => c instanceof Node ? c : String(c)));
  return node;
}
const $ = selector => document.querySelector(selector);
const plural = (n, word, many = word + "s") => `${n.toLocaleString()} ${n === 1 ? word : many}`;
const keptByName = p => state.data.rules.kept.some(words => (p.lock || "").startsWith(words));          // something the rules protect wherever it turns up
const both = list => list.length < 2 ? list.join("") : `${list.slice(0, -1).join(", ")} and ${list[list.length - 1]}`;
const shortPlace = path => { const root = state.data.rules.projects.map(f => `~/${f}/`).find(f => path.startsWith(f)); return root ? path.slice(root.length) : path; };
const appOf = id => state.data.apps.find(a => a.id === id) || { id, name: id };
const ago = seconds => { if (!seconds) return "never"; const m = Math.round((Date.now() / 1000 - seconds) / 60); return m < 1 ? "just now" : m < 60 ? `${m} min ago` : m < 1440 ? `${Math.round(m / 60)} h ago` : new Date(seconds * 1000).toLocaleDateString(); };
const isOld = p => p.project && (state.data.old.has(p.project));
const bundled = item => !!item.bundle || item.on_request === false;      // came with something else, not added on its own
const safeLink = url => /^https:\/\//.test(url || "") ? url : null;

async function prove() {                                         // is it the panel that answers? After it stopped, another program could be in its place
  const word = [...crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, "0")).join(""), said = await fetch("/api/ping?word=" + word).then(r => r.json()), text = new TextEncoder();
  if (!said.proof) return { version: String(said.version), proven: null };          // a panel from before 0.11 can't show it, and neither can something else
  const key = await crypto.subtle.importKey("raw", text.encode(sessionStorage.getItem(KEY) || "none"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mine = [...new Uint8Array(await crypto.subtle.sign("HMAC", key, text.encode(`control-panel\n${location.port}\n${word}`)))].map(b => b.toString(16).padStart(2, "0")).join("");
  return { version: String(said.version), proven: mine === said.proof };
}
async function check() {                                         // before every question
  const { version, proven } = await prove();
  if (proven === null) { restartScreen(version, true); throw new Error("The panel was updated"); }
  if (!proven) { lockScreen(); throw new Error("Open the panel with its launcher"); }
}
async function api(path, body) {
  let reply;
  try {
    await check();
    reply = await fetch("/api/" + path, { method: body ? "POST" : "GET", headers: { "X-Panel-Key": sessionStorage.getItem(KEY) || "", ...(body && { "Content-Type": "application/json" }) }, body: body && JSON.stringify(body) });
  } catch (error) { throw error instanceof TypeError ? new Error("The panel does not answer") : error; }
  if (reply.status === 401) { lockScreen(); throw new Error("Open the panel with its launcher"); }
  const data = await reply.json().catch(() => ({ error: "The panel did not answer properly" }));
  if (data.error) throw new Error(data.error);
  return data;
}
let toastTimer;
function toast(text) { const box = $("#toast"); box.textContent = text; box.classList.add("on"); clearTimeout(toastTimer); toastTimer = setTimeout(() => box.classList.remove("on"), 3500); }
function lockScreen() {
  $("#app").replaceChildren(h("div.lock-screen", {}, h("h1", {}, "Open the panel with its launcher"),
    h("p", {}, (LINUX ? "Open Control Panel from your apps." : "Open Mac Control Panel from your Applications folder.") + " It opens this page with a private key, so other programs and websites can’t use the panel.")));
}

const waitScreen = (title, about) => $("#app").replaceChildren(h("div.lock-screen", {}, h("h1", {}, title), h("p", {}, about)));
async function restartPanel(version) {                          // after the panel was updated: it starts over by itself, and this page follows
  state.stale = true;
  waitScreen(`Starting version ${version}…`, "This takes a few seconds.");
  await api("restart", {}).catch(() => {});
  for (let n = 0; n < 90; n++) {
    await new Promise(r => setTimeout(r, 700));
    const now = await prove().catch(() => null);                // the page is only loaded again from something that shows it is the panel, because the key stays in this tab
    if (now?.proven && (now.version === version || n > 30)) return location.reload();
    if (now?.proven === null && now.version === version) return waitScreen(`Version ${version} is running`, `It is from before this page could check that it is the panel. Quit ${PANEL} and open it again to go on.`);
  }
  waitScreen("The panel did not come back", `Quit ${PANEL} and open it again. If the new version does not start, the panel goes back to the one before by itself.`);
}
const later = (a, b) => { const [x, y] = [a, b].map(v => v.split(".").map(Number)); for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i]; return false; };
function restartScreen(running, unknown) {                      // this page and the program behind it are different versions. `unknown`: it can't show that it is the panel, so it gets no key
  state.stale = true;
  if (!unknown && later(running, RELEASE) && sessionStorage.getItem("reloaded") !== running) { sessionStorage.setItem("reloaded", running); return location.reload(); }
  waitScreen("Restart the panel to finish updating it", "The panel has been updated, but the old version is still running.");
  const canRestart = !unknown && later(running, "0.4.9");
  $(".lock-screen").append(canRestart ? h("button.btn.primary", { type: "button", onclick: () => restartPanel(RELEASE) }, "Restart it") : h("p", {}, "Quit " + PANEL + " and open it again. If you started it from Terminal, press Control-C there first."));
}

// ------------------------------------------------------------------ data
let asks = 0, shown = 0;
async function load() {
  const turn = ++asks, fresh = await api("snapshot?since=" + (state.data?.version ?? ""));
  if (turn < shown) return false;                                // a later question was answered first, and that is newer
  shown = turn;
  if (fresh.same) return false;
  if (fresh.release !== RELEASE) { restartScreen(fresh.release); throw new Error("The panel was updated"); }
  fresh.old = new Set(fresh.projects.filter(p => p.archived || p.older).map(p => p.path));
  fresh.byId = new Map(fresh.items.map(i => [i.id, i]));
  state.data = fresh;
  return true;
}
async function poll() {
  if (state.stale) return;
  try { if (await load()) render(); } catch (error) { if (!state.data) $("#app").replaceChildren(h("p.boot", {}, error.message)); else setScanNote("The panel has stopped. Start it again with its launcher."); }
  setTimeout(poll, state.data?.scanning.length ? 1500 : 15000);
}
function setScanNote(text) { const note = $(".scan"); if (note) note.textContent = text; }

const here = route => !LINUX || route !== "homebrew" || state.data.items.some(i => i.kind === "brew");

function places(item) {
  return item.placements.filter(p => (state.older || !isOld(p)) && (state.scope === "all" || p.scope === state.scope));
}
function listed(kinds) {
  const words = state.text.toLowerCase().split(/\s+/).filter(Boolean);
  return state.data.items.filter(item => {
    if (kinds && !kinds.includes(item.kind)) return false;
    const found = places(item);
    if (!found.length) return false;
    if (kinds && !words.length && ["skill", "mcp", "agent", "command", "brew"].some(k => kinds.includes(k))) {
      if (state.view === "yours" && bundled(item)) return false;
      if (state.view === "bundled" && !bundled(item)) return false;
    }
    if (state.app && !found.some(p => p.apps.some(a => a.id === state.app))) return false;          // in the places that are shown, not in another copy
    if (PAGES[state.route]?.cli && (!item.bins?.length || (item.kind === "macapp" && item.manager !== "snap") || (state.by === "update" ? !item.placements.some(p => p.update) : state.by && item.manager !== state.by))) return false;
    if (!words.length) return true;
    const text = [item.name, item.title, item.desc, item.source, item.manager, item.bundle?.name, ...(item.bins || []), ...found.map(p => p.path)].join(" ").toLowerCase();
    return words.every(w => text.includes(w));
  });
}
function use(item, appId) {
  let best = "none";
  const rank = { none: 0, project: 1, off: 2, also: 3, own: 4 };
  for (const p of places(item)) for (const a of p.apps) if (a.id === appId) {
    const how = p.scope === "project" ? "project" : p.enabled === false ? "off" : a.how;
    if (rank[how] > rank[best]) best = how;
  }
  return best;
}
const USE = { own: "loads it from its own folder or settings", also: "also loads it, from another app’s folder", off: "has it switched off", project: "loads it in some projects only", none: "does not have it" };
const matrixApps = kinds => state.data.apps.filter(a => a.installed && (kinds.includes("extension") ? a.extensions : state.data.items.some(i => kinds.includes(i.kind) && !i.bundle && i.apps.includes(a.id)) || (kinds.includes("skill") && a.skills) || (kinds.includes("mcp") && a.mcp)));

// ------------------------------------------------------------------ frame
function render() {
  if (!state.data) return;
  const d = state.data, keep = $(".body")?.scrollTop, focus = document.activeElement?.id;
  const count = kinds => d.items.filter(i => kinds.includes(i.kind) && !bundled(i) && i.placements.some(p => !isOld(p))).length;
  const link = (route, title, number) => h("li", {}, h("a", { href: "#/" + route, "aria-current": state.route === route ? "page" : null }, title, number != null && h("span", {}, number)));
  const group = name => Object.entries(PAGES).filter(([route, p]) => p.group === name && !p.cli && here(route)).map(([route, p]) => link(route, p.title, count(p.kinds)));
  const body = h("main.body", { id: "main", tabIndex: -1 }, page());
  $("#app").replaceChildren(h("div.shell", {},
    h("nav.side", { "aria-label": "Sections" },
      h("div.machine", {}, h("b", {}, d.machine.name), h("span", {}, d.machine.os)),
      h("ul", {}, link("overview", "Overview"), link("ask", "Ask"), link("updates", "Updates", updatesFound().length || null), link("care", "Project updates"), link("safety", "Safety check", risky().filter(r => !r.item.bundle).length || null), link("cleanup", "Clean up", cleanable().length || null), link("disk", "Disk space"), link("usage", "What you use"), link("changes", "What changed")),
      h("div", {}, h("h2", {}, "AI tools"), h("ul", {}, group("ai"))),
      h("div", {}, h("h2", {}, "Developer tools"), h("ul", {}, link("tools", PAGES.tools.title, d.items.filter(i => PAGES.tools.kinds.includes(i.kind) && i.bins?.length && !bundled(i) && (i.kind !== "macapp" || i.manager === "snap")).length), link("managers", "Package managers", d.managers.methods?.length || null), group("dev"))),
      h("div", {}, h("h2", {}, "Applications"), h("ul", {}, group("mac"))),
      h("div", {}, h("h2", {}, "By place"), h("ul", {}, link("apps", "AI apps", d.apps.filter(a => a.installed).length), link("projects", "Projects", d.projects.filter(p => p.found && !p.archived).length), link("setups", "Setups", d.setups.length || null), link("other", d.other || "Other computer"))),
      h("ul", {}, link("points", "Restore points"), link("checkup", "Weekly check-up"), link("activity", "Activity and undo"), d.rules.inventory && link("library", "Full inventory"))),
    h("div.main", {},
      h("div.bar", {},
        h("input", { type: "search", id: "search", placeholder: "Search everything", "aria-label": "Search everything", value: state.route === "search" ? state.text : "",
          oninput: e => { state.text = e.target.value; if (state.text && state.route !== "search") location.hash = "#/search"; else render(); } }),
        h("button.btn.primary", { onclick: installMenu }, "Install…"),
        h("span.scan", {}, d.scanning.length ? `Scanning this ${PC}…` : `Scanned ${ago(d.times.ai)}`),
        h("button.btn", { disabled: d.scanning.length > 0, onclick: refresh }, "Rescan")),
      body)));
  if (state.open) drawer();
  if (keep) body.scrollTop = keep;
  if (focus) { const field = document.getElementById(focus); field?.focus(); if (field?.setSelectionRange && field.type !== "checkbox") field.setSelectionRange(field.value.length, field.value.length); }
}
async function refresh() { await api("refresh", { parts: ["walk", "tools"] }); state.data.scanning = ["walk"]; render(); }

function go() {
  const [, route = "overview", arg = ""] = location.hash.split("/");
  if (route !== state.route || decodeURIComponent(arg) !== state.arg) Object.assign(state, { point: null, typedKeys: null });          // ticks and typed keys belong to one restore point
  if (route !== state.route) { Object.assign(state, { text: route === "search" ? state.text : "", app: "", scope: "all", view: "yours", open: null, kind: "", clean: null, group: 0, point: null, by: "" }); state.ticks.clear(); state.side.clear(); }
  state.route = route; state.arg = decodeURIComponent(arg); state.open = null;
  if (route === "activity") api("activity").then(a => { state.activity = a; render(); }).catch(e => toast(e.message));
  if (route === "library" && !state.library) findLibrary(0);
  if (route === "points") loadPoints();
  if (route === "disk") { state.space = null; loadDisk(); }
  if (route === "other") { state.sent = null; loadOther(); }
  if (route === "care") loadCare();
  if (route === "updates" && arg === "all") { history.replaceState(null, "", "/#/updates"); if (!dialog.open && !state.weighing) updateAll(); }      // from the menu bar
  render();
  const body = $(".body"); if (body) body.scrollTop = 0;
}
window.addEventListener("hashchange", go);
window.addEventListener("keydown", event => {
  if (event.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName) && !$("#dialog").open) { event.preventDefault(); $("#search")?.focus(); }
  if (event.key === "Escape" && state.open && !$("#dialog").open) closeDrawer();
});

function page() {
  if (PAGES[state.route]) return listPage(PAGES[state.route]);
  return ({ overview, search, apps: appsPage, projects: projectsPage, activity: activityPage, library: libraryPage, updates: updatesPage, disk: diskPage, care: carePage, other: otherPage, safety: safetyPage, usage: usagePage, changes: changesPage, setups: setupsPage, ask: askPage, cleanup: cleanupPage, managers: managersPage, points: pointsPage, checkup: checkupPage })[state.route]?.() || overview();
}
const head = (title, about, ...actions) => h("div.head", {}, h("h1", {}, title), h("div.actions", {}, actions), about && h("p", {}, about));

// ------------------------------------------------------------------ the panel itself
const lookAgain = async () => { try { const s = await api("self/look", {}); await load(); render(); toast(s.latest ? `Version ${s.latest} is out` : s.problem ? "GitHub did not answer. See the note on this page" : "This is the newest version"); } catch (error) { toast(error.message); } };
function selfNote(always) {
  const s = state.data.self, needs = ["gh", "sign-in", "access"].includes(s.problem);
  if (s.wentBack) return h("p.note", {}, `Version ${s.wentBack.from} did not start properly, so the panel went back to ${s.wentBack.to} by itself. It will not offer that version again. `, h("button.btn.small", { type: "button", onclick: async () => { await api("self/seen", {}); await load(); render(); } }, "OK"));
  if (s.latest) return h("div.note.plain.update", {}, h("div.grow", {}, h("b", {}, `${PANEL} ${s.latest} is out`), h("p", {}, `You have ${s.version}. It updates and restarts by itself, and you can go back.`)),
    s.notes && h("button.btn.small", { type: "button", onclick: () => openDialog(`New in ${s.latest}`, null, [h("div.prose", {}, prose(s.notes))], [h("button.btn", { type: "button", onclick: closeDialog }, "Close"), h("button.btn.primary", { type: "submit" }, "Update…")], updatePanel) }, "What is new"),
    h("button.btn.primary.small", { type: "button", onclick: updatePanel }, "Update…"));
  if (!always) return null;
  return h("div.note.plain.update", {}, h("div.grow", {}, h("b", {}, `${PANEL} ${s.version}`), h("p", {}, needs ? "It can’t look for its own updates yet, because its GitHub page is private. Sign in to GitHub once and it can." : s.problem ? `GitHub could not be reached${s.checked ? ", last tried " + ago(s.checked) : ""}.` : s.checked ? `The newest version, checked ${ago(s.checked)}.` : "Not checked for its own updates yet.")),
    h("button.btn.small", { type: "button", onclick: needs ? signIn : lookAgain }, needs ? "Sign in to GitHub…" : "Look again"));
}
const updatePanel = () => confirmPlan({ action: "self_update", version: state.data.self.latest }, "Update");
const prose = text => text.split(/\n{2,}/).map(block => /^\s*[-*] /.test(block) ? h("ul", {}, block.split(/\n(?=\s*[-*] )/).map(l => h("li", {}, plain(l.replace(/^\s*[-*] /, ""))))) : h("p", {}, plain(block)));
const plain = text => text.replace(/```\w*\n?/g, "").replace(/[*`]{1,2}([^*`]+)[*`]{1,2}/g, "$1").replace(/^#+ /gm, "").replace(/\[([^\]]+)\]\([^)]*\)/g, "$1").trim();
async function signIn() {
  if (state.data.self.problem === "gh") return LINUX ? confirmPlan({ action: "install_package", manager: "apt", name: "gh" }, "Install") : confirmPlan({ action: "install_package", manager: "brew", name: "gh" }, "Install");
  const code = h("p.code", {}, "Asking GitHub for a code…"), note = h("p", {}, "");
  openDialog("Sign in to GitHub", "This uses GitHub’s own tool. The panel never sees your password. The sign-in stays on this " + PC + ".", [h("ol.steps", {}, h("li", {}, "Remember or copy this code:"), h("li", {}, "Open ", h("a", { href: "https://github.com/login/device", target: "_blank", rel: "noreferrer" }, "github.com/login/device"), ", sign in and type the code."), h("li", {}, "Come back here. The panel notices by itself.")), code, note], [cancel()]);
  try {
    await api("self/sign-in", {});
    while (dialog.open && dialog.contains(code)) {
      const s = await api("self/sign-in");
      if (s.code) code.textContent = s.code;
      if (s.state === "done") { closeDialog(); toast("Signed in to GitHub"); await lookAgain(); return; }
      if (s.state === "failed") { problem("GitHub did not finish the sign-in. Close this and try again."); return; }
      await new Promise(r => setTimeout(r, 1000));
    }
  } catch (error) { problem(error.message); }
}

// ------------------------------------------------------------------ pages
function overview() {
  const d = state.data, issues = d.attention;
  const tile = (route, p) => {
    const here = d.items.filter(i => p.kinds.includes(i.kind) && i.placements.some(q => !isOld(q))), extra = here.filter(bundled).length;
    return h("a", { href: "#/" + route }, h("b", {}, (here.length - extra).toLocaleString()), h("span", {}, p.title), extra > 0 && h("small", {}, `and ${extra} ${p.kinds.includes("brew") ? "needed by others" : "from plugins and apps"}`));
  };
  const act = issue => ["broken", "failed", "file"].includes(issue.type) ? [h("button.btn.small.primary", { onclick: () => fixIt(issue.file ? { file: issue.file } : { id: brokenPlace(d.byId.get(issue.item)).id }, issue.title) }, "Fix it…"), issue.item && h("button.btn.small", { onclick: () => openItem(issue.item) }, "Open")]
    : issue.type === "unused"
    ? h("button.btn.small", { onclick: () => cleanUnused(issue) }, "Clean up…")
    : h("button.btn.small", { onclick: () => issue.type === "differs" ? compareCopies(d.byId.get(issue.item)) : openItem(issue.item) }, issue.type === "differs" ? "Compare…" : "Open");
  return [head("Overview", `What is installed on this ${PC}, which apps use it, and what needs a look.`),
    selfNote(false),
    h("div.counts", {}, Object.entries(PAGES).filter(([route]) => here(route)).map(([route, p]) => tile(route, p))),
    upkeep(),
    h("section.section", {}, h("h2", {}, issues.length ? "Needs a look" : d.times.ai ? "Nothing needs a look" : "Still looking"),
      issues.length > 0 && h("ul.rows", {}, issues.map(i => h("li", {}, h("div.grow", {}, h("b", {}, i.title), " ", KIND[i.kind] && h("span.tag", {}, KIND[i.kind]), h("p", {}, i.detail), i.paths?.map(p => h("div.path", {}, p))), act(i))))),
    h("section.section", {}, h("h2", {}, "Older folders"), h("ul.rows", {}, h("li", {}, h("div.grow", {}, h("b", {}, both([...(LINUX ? [] : ["Desktop", "Documents"]), "Downloads", ...d.rules.older])),
      h("p", {}, d.times.older ? `Last checked ${ago(d.times.older)}. Turn on “Older folders” on any list to include them.` : LINUX ? "Not checked yet." : "Not checked yet. This takes a few minutes, and macOS may ask for permission to look in them.")),
      h("button.btn.small", { disabled: d.scanning.length > 0, onclick: async () => { await api("refresh", { parts: ["older"] }); d.scanning = ["older"]; render(); } }, d.scanning.includes("older") ? "Checking…" : "Check them")))),
    d.warnings.length > 0 && h("section.section", {}, h("h2", {}, "Could not read"), h("ul.rows", {}, d.warnings.map(w => h("li", {}, h("p", {}, w)))))];
}

function filters(config) {
  const ways = config.cli && [...new Set(state.data.items.filter(i => config.kinds.includes(i.kind) && i.bins?.length && (i.kind !== "macapp" || i.manager === "snap")).map(i => i.manager))].sort((a, b) => MANAGER[a].localeCompare(MANAGER[b]));
  const bundles = ["skill", "mcp", "agent", "command", "brew"].some(k => config.kinds.includes(k));
  const brew = config.kinds.includes("brew");
  const seg = (value, label) => h("button", { type: "button", "aria-pressed": String(state.view === value), onclick: () => { state.view = value; render(); } }, label);
  const hasProjects = config.group === "ai" && !["extension", "connector"].includes(config.kinds[0]);
  return h("div.filters", {},
    h("input", { type: "search", id: "filter", placeholder: "Filter this list", "aria-label": "Filter this list", value: state.text, oninput: e => { state.text = e.target.value; render(); }, size: 24, className: "narrow" }),
    bundles && h("div.seg", { role: "group", "aria-label": "Which to show" }, seg("yours", brew ? "Chosen by you" : "Added by you"), seg("bundled", brew ? "Needed by others" : "From plugins and apps"), seg("all", "All")),
    ways?.length > 1 && h("select", { id: "by", "aria-label": "How it was installed", onchange: e => { state.by = e.target.value; render(); } }, h("option", { value: "" }, "Installed any way"), h("option", { value: "update", selected: state.by === "update" }, "With an update"), ways.map(w => h("option", { value: w, selected: w === state.by }, MANAGER[w]))),
    hasProjects && h("select", { id: "scope", "aria-label": "Where", value: state.scope, onchange: e => { state.scope = e.target.value; render(); } }, [["all", "Everywhere"], ["user", "Computer-wide only"], ["project", "In projects only"]].map(([v, t]) => h("option", { value: v, selected: v === state.scope }, t))),
    config.matrix && h("select", { id: "appfilter", "aria-label": "App", onchange: e => { state.app = e.target.value; render(); } }, h("option", { value: "" }, "Any app"), state.data.apps.filter(a => state.data.items.some(i => config.kinds.includes(i.kind) && i.apps.includes(a.id))).map(a => h("option", { value: a.id, selected: a.id === state.app }, a.name + (a.installed ? "" : " (not installed)")))),
    hasProjects && state.data.old.size > 0 && h("label.check", {}, h("input", { type: "checkbox", id: "older", checked: state.older, onchange: e => { state.older = e.target.checked; render(); } }), "Older folders"));
}
function listPage(config) {
  const rows = config.cli ? listed(config.kinds).sort((a, b) => called(a).localeCompare(called(b), undefined, { sensitivity: "base" })) : listed(config.kinds), add = { skills: ["Install a skill…", installSkill], mcp: ["Add a server…", addServer], plugins: ["Install a plugin…", installPlugin], homebrew: ["Install…", () => installPackage("brew")], node: ["Install…", () => installPackage("npm")], python: ["Install…", () => installPackage("uv")], tools: ["Install…", installMenu], apt: ["Install…", () => installPackage("apt")], ...(LINUX && { macapps: ["Install…", () => installPackage("snap")] }) }[state.route];
  return [head(config.title, config.about, state.route === "mcp" && h("button.btn", { disabled: state.checking, onclick: testAll }, state.checking ? "Testing…" : "Test all"), config.cli && lookButton(), add && h("button.btn", { onclick: add[1] }, add[0])), filters(config), config.matrix && key(config), rows.length ? table(rows, config) : h("div.sheet", {}, h("p.empty", {}, emptyText(config)))];
}
const emptyText = config => state.text ? `Nothing here matches “${state.text}”.` : state.data.items.some(i => config.kinds.includes(i.kind)) ? "Nothing here with these filters." : "Nothing installed yet.";
const key = config => h("div.key", {}, h("span", {}, h("i.own"), "Has it"), !config.kinds.includes("extension") && h("span", {}, h("i.also"), "Also loads it from another app’s folder"), !config.kinds.includes("extension") && h("span", {}, h("i.project"), "Only in some projects"), h("span", {}, h("i.off"), "Switched off"), ["skill", "mcp", "extension"].includes(config.kinds[0]) && h("span", {}, "Click an empty cell to deploy there"));

function status(item) {
  const own = places(item);
  return h("span.tags", {}, own.some(p => p.status === "broken") && h("span.tag.bad", {}, "Broken"), item.variants > 1 && h("span.tag.warn", { title: "Copies of this are not all the same" }, `${item.variants} versions`),
    own.length > 0 && own.every(p => p.status === "off") && h("span.tag", {}, "Off"), own.some(p => p.status === "cloud") && h("span.tag", {}, "In iCloud"), own.some(p => p.update) && h("span.tag", {}, "Update available"),
    testTag(own.map(p => p.test).filter(Boolean).sort((a, b) => (a.state === "ok") - (b.state === "ok"))[0]),
    own.every(p => p.lock) && !item.bundle && item.kind !== "connector" && h("span.tag", { title: own[0]?.lock }, "View only"));
}
const lookButton = () => h("button.btn", { disabled: state.data.scanning.length > 0, onclick: async () => { await api("refresh", { parts: ["updates"] }); state.data.scanning = ["updates"]; render(); } }, state.data.scanning.includes("updates") ? "Checking…" : "Check for updates");
const called = item => item.title || item.name;
const nameCell = (item, note) => h("td.name", {}, h("button", { type: "button", onclick: () => openItem(item.id) }, called(item)), " ", status(item), h("p", {}, note || item.desc || item.placements[0].runs || ""));

function table(rows, config) {
  const shown = rows.slice(0, 600);
  let header, line;
  if (config.matrix) {
    const apps = matrixApps(config.kinds), deployable = ["skill", "mcp", "extension"];
    header = [h("th", {}, plural(rows.length, KIND[config.kinds[0]].toLowerCase() === "mcp server" ? "MCP server" : config.kinds.length > 1 ? "item" : KIND[config.kinds[0]].toLowerCase())), apps.map(a => h("th.app", {}, SHORT[a.id] || a.name)), h("th.num", {}, "Projects"), h("th", {}, "From")];
    line = item => {
      const projects = new Set(places(item).filter(p => p.project).map(p => p.project)).size;
      return [nameCell(item), apps.map(a => { const how = use(item, a.id), can = (how === "none" || how === "project") && deployable.includes(item.kind) && canTake(a, item.kind);
        return h("td.app", {}, h("button.cell", { type: "button", "aria-label": `${item.name}: ${a.name} ${USE[how]}${can ? ". Deploy it there" : ""}`, title: `${a.name} ${USE[how]}`, onclick: () => can ? deploy(item, a.id) : openItem(item.id) }, h("i." + how, can || how !== "none" ? {} : { className: "" }))); }),
        h("td.num", {}, projects || ""), h("td.meta", {}, item.bundle?.name || item.source || (item.kind === "mcp" ? (item.placements[0].mcp?.transport !== "stdio" ? "Remote" : `This ${PC}`) : ""))];
    };
  } else if (config.group === "mac") {
    header = [h("th", {}, plural(rows.length, "app")), h("th", {}, "Version"), h("th", {}, "From"), h("th", {}, "Last opened"), h("th.num", {}, "Size")];
    line = item => [nameCell(item, item.desc || item.placements[0].path), h("td.meta", {}, item.version || ""), h("td.meta", {}, MANAGER[item.manager]), h("td.meta", {}, item.opened || "Not on record"), h("td.num", {}, bytes(item.size))];
  } else if (config.cli) {
    header = [h("th", {}, plural(rows.length, "tool")), h("th", {}, "Version"), h("th", {}, "Installed with"), h("th", {}, "Where"), h("th", {}, "")];
    line = item => { const p = places(item)[0], act = (action, verb) => () => confirmPlan({ action, ids: [p.id] }, verb), names = item.bins.length > 1 || called(item) !== item.bins[0] ? item.bins : [];
      return [h("td.name", {}, h("button", { type: "button", onclick: () => openItem(item.id) }, called(item)), " ", status(item), h("p", {}, item.desc || "No description."), names.length > 0 && h("p", {}, h("code", {}, names.slice(0, 6).join(", ") + (names.length > 6 ? ` and ${names.length - 6} more` : "")))),
        h("td.meta", {}, p.update ? updateText(p) : item.version || "Not known"), h("td.meta", {}, item.how || MANAGER[item.manager]), h("td.meta.where", {}, h("span.path", {}, item.where?.[0] || p.path)),
        h("td.acts", {}, p.update && !p.update.blocked ? h("button.btn.small.primary", { type: "button", onclick: act("update", "Update") }, "Update…") : item.blind && !p.lock && h("button.btn.small", { type: "button", title: "There is no list to look the newest version up in, but the tool can look for itself", onclick: act("update", "Update") }, "Update…"),
          item.removable && h("button.btn.small", { type: "button", onclick: act("remove", "Uninstall") }, "Uninstall…"), item.owner && appItem(item) && h("button.btn.small", { type: "button", onclick: () => openItem(appItem(item).id) }, "See the app"))]; };
  } else if (config.group === "dev") {
    header = [h("th", {}, plural(rows.length, "package")), h("th", {}, "Version"), h("th", {}, "Installed with"), h("th", {}, "Used by"), h("th", {}, "Added")];
    line = item => [nameCell(item), h("td.meta", {}, item.version || ""), h("td.meta", {}, MANAGER[item.manager]), h("td.meta", {}, usedBy(item)), h("td.meta.num", {}, item.placements[0].added || "")];
  } else {
    header = [h("th", {}, plural(rows.length, "connector")), h("th", {}, "Where to change it")];
    line = item => [nameCell(item), h("td.meta", {}, h("a", { href: "https://claude.ai/customize/connectors", target: "_blank", rel: "noreferrer" }, "claude.ai"))];
  }
  return [h("div.sheet", {}, h("table" + (config.cli ? ".cli" : ""), {}, h("thead", {}, h("tr", {}, header)), h("tbody", {}, shown.map(item => h("tr", { "aria-selected": String(state.open === item.id) }, line(item)))))),
    rows.length > shown.length && h("p.empty", {}, `Showing the first ${shown.length}. Filter to see the rest.`)];
}
const MANAGER = { brew: "Homebrew", cask: "Homebrew cask", npm: "npm", pnpm: "pnpm", bun: "Bun", uv: "uv", pipx: "pipx", cargo: "Cargo", dotnet: ".NET", python: "Homebrew’s Python", cli: "App or own installer", mas: "App Store", sparkle: "Its own updater", self: "Its maker", apt: "apt", snap: "Snap", flatpak: "Flatpak", appimage: "AppImage", own: "Its own installer" };
const bytes = n => !n ? "" : n >= 1e12 ? `${(n / 1e12).toFixed(1)} TB` : n > 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n > 1e6 ? `${Math.round(n / 1e6)} MB` : `${Math.max(1, Math.round(n / 1e3))} KB`;
const appItem = item => state.data.items.find(i => i.placements.some(p => p.id === item.owner));
function usedBy(item) {
  const parts = [...new Set([...(item.usedBy || []).map(u => u.name + (u.kind === "hook" ? " hook" : " MCP")), ...(item.needed_by || [])])];
  return parts.slice(0, 3).join(", ") + (parts.length > 3 ? ` and ${parts.length - 3} more` : "");
}

function search() {
  if (!state.text.trim()) return [head("Search", "Type in the box above. It looks through names, descriptions, commands and folders.")];
  const rows = listed(null);
  const groups = Object.entries(PAGES).map(([route, p]) => [p, rows.filter(i => p.kinds.includes(i.kind))]).filter(([, r]) => r.length);
  return [head(`${plural(rows.length, "result")} for “${state.text}”`), state.data.old.size > 0 && filters({ kinds: ["rule"], group: "ai", matrix: false }).lastChild, groups.map(([p, found]) => h("section.section", {}, h("h2", {}, p.title), h("ul.rows", {}, found.slice(0, 40).map(resultRow)), found.length > 40 && h("p.empty", {}, `${found.length - 40} more. Type more to narrow it down.`))),
    state.data.rules.inventory && h("p", {}, h("a", { href: "#/library", onclick: () => { state.libraryText = state.text; state.library = null; } }, "Look in the full inventory instead"))];
}
const resultRow = item => h("li", {}, h("div.grow", {}, h("b", {}, called(item)), " ", h("span.tag", {}, KIND[item.kind]), " ", status(item), h("p", {}, (item.desc || "").slice(0, 160)), h("span.path", {}, places(item)[0]?.path || item.placements[0].path)), h("button.btn.small", { onclick: () => openItem(item.id) }, "Open"));

function appsPage() {
  const one = app => {
    const mine = state.data.items.filter(i => i.apps.includes(app.id) && i.placements.some(p => !p.project && p.apps.some(a => a.id === app.id)));
    const count = kind => mine.filter(i => i.kind === kind).length;
    const parts = ["skill", "mcp", "plugin", "agent", "command", "rule", "hook", "extension"].map(k => count(k) && h("a", { href: "#/" + pageOf(k), onclick: () => setTimeout(() => { state.app = app.id; state.view = "all"; state.scope = "user"; render(); }) }, plural(count(k), KIND[k] === "MCP server" ? "MCP server" : KIND[k].toLowerCase()))).filter(Boolean);
    return h("li", {}, h("div.grow", {}, h("b", {}, app.name), " ", !app.installed && h("span.tag", {}, "Not installed"), h("p", {}, parts.length ? parts.flatMap((p, i) => i ? [", ", p] : [p]) : "Nothing found for it"),
      h("p", {}, app.skills && ["Skills: ", h("span.path", {}, app.skills), "  "], app.mcp && ["Servers: ", h("span.path", {}, app.mcp)])));
  };
  const list = on => state.data.apps.filter(a => a.installed === on);
  return [head("AI apps", "What each AI app loads computer-wide, including what it reads from other apps’ folders."), h("section.section", {}, h("ul.rows", {}, list(true).map(one))), h("section.section", {}, h("h2", {}, "Leftover folders from apps that are not installed"), h("ul.rows", {}, list(false).map(one)))];
}

function projectsPage() {
  if (state.arg) {
    const project = state.data.projects.find(p => p.path === state.arg);
    const inside = state.data.items.filter(i => i.placements.some(p => p.project === state.arg));
    return [head(project?.name || state.arg, null, h("button.btn", { onclick: () => editSetup({ name: project?.name || "", items: inside.filter(i => ["skill", "mcp"].includes(i.kind)).map(i => ({ place: i.placements.find(p => p.project === state.arg).id })) }) }, "Save as a setup…"), h("a.btn", { href: "#/projects" }, "All projects")), h("p.path", {}, state.arg), h("div.section"),
      ["skill", "mcp", "plugin", "agent", "command", "rule", "hook"].map(kind => { const rows = inside.filter(i => i.kind === kind); return rows.length > 0 && h("section.section", {}, h("h2", {}, plural(rows.length, KIND[kind] === "MCP server" ? "MCP server" : KIND[kind].toLowerCase())), h("ul.rows", {}, rows.map(i => h("li", {}, h("div.grow", {}, h("b", {}, i.name), h("p", {}, (i.desc || i.placements.find(p => p.project === state.arg).runs || "").slice(0, 200)), h("span.path", {}, i.placements.filter(p => p.project === state.arg).map(p => p.path.replace(state.arg + "/", "")).join(", "))), h("button.btn.small", { onclick: () => openItem(i.id) }, "Open"))))); }),
      !inside.length && h("p.empty", {}, "No AI settings in this project yet. Open any skill or server and choose Deploy to add one.")];
  }
  const count = {};
  for (const i of state.data.items) for (const path of new Set(i.placements.map(p => p.project).filter(Boolean))) count[path] = (count[path] || 0) + 1;
  const shown = state.data.projects.filter(p => state.older || !p.archived);
  return [head("Projects", "Folders with their own skills, servers, agents or rules. These load only when an app is working in that folder."),
    h("div.filters", {}, h("label.check", {}, h("input", { type: "checkbox", id: "older", checked: state.older, onchange: e => { state.older = e.target.checked; render(); } }), "Older folders")),
    h("div.sheet", {}, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, plural(shown.length, "folder")), h("th.num", {}, "Items"))), h("tbody", {}, shown.sort((a, b) => (count[b.path] || 0) - (count[a.path] || 0)).map(p => h("tr", {}, h("td.name", {}, h("button", { type: "button", onclick: () => { location.hash = "#/projects/" + encodeURIComponent(p.path); } }, p.name), " ", p.archived && h("span.tag", {}, "Older"), h("p.path", {}, p.path)), h("td.num", {}, count[p.path] || ""))))))];
}

function activityPage() {
  return [head("Activity and undo", "Every change made here. Removed files and the original settings files stay in a private backup folder."),
    state.activity.length ? h("ul.rows", {}, state.activity.map(e => h("li", {}, h("div.grow", {}, h("b", {}, e.title), " ", e.status === "failed" && h("span.tag.bad", {}, "Stopped part-way"), e.undone && h("span.tag", {}, "Undone"), e.problems?.length > 0 && h("span.tag.warn", {}, "Partly done"), h("p", {}, new Date(e.time).toLocaleString()),
      h("details", {}, h("summary", {}, "What it did"), h("ol.steps", {}, e.steps.map(s => h("li", {}, s))), e.log?.length > 0 && h("pre", {}, e.log.join("\n")), h("p", {}, "Backup: ", h("span.path", {}, e.folder)))), e.kept && h("button.btn.small", { onclick: () => forget(e) }, "Delete backup…"), e.canUndo && h("button.btn.small", { onclick: () => confirmPlan({ action: "undo", id: e.id }, "Undo") }, "Undo…"))))
      : h("div.sheet", {}, h("p.empty", {}, "No changes yet."))];
}

async function forget(entry) {
  try {
    const { size } = await api("activity/size", { id: entry.id });
    openDialog("Delete this backup for good?", `“${entry.title}” can’t be undone after this. It frees ${bytes(size) || "almost nothing"}.`, [], [cancel(), h("button.btn.danger", { type: "submit" }, "Delete the backup")], async () => { await api("activity/forget", { id: entry.id }); closeDialog(); state.activity = await api("activity"); render(); toast("Backup deleted"); });
  } catch (error) { toast(error.message); }
}

async function findLibrary(offset) {
  const asked = state.libraryAsked = {}, about = state.libraryText + "\n" + state.libraryDomain;          // only the answer to the last question counts
  try {
    const found = await api(`library?q=${encodeURIComponent(state.libraryText)}&domain=${encodeURIComponent(state.libraryDomain)}&offset=${offset}`);
    if (asked !== state.libraryAsked) return;
    found.about = about;
    state.library = offset ? { ...found, rows: [...state.library.rows, ...found.rows] } : found;
    if (state.route === "library") render();
  } catch (error) { toast(error.message); }
}
let libraryTimer;
function libraryPage() {
  const l = state.library;
  return [head("Full inventory", LINUX ? "Every package, snap, Flatpak part and background service on this computer, including Ubuntu’s own. View only." : "Everything the inventory library in this project has catalogued, including Mac apps and system parts. View only, and as fresh as its last sync."),
    h("div.filters", {}, h("input.narrow", { type: "search", id: "libtext", "aria-label": "Search the inventory", placeholder: "Search the inventory", value: state.libraryText, oninput: e => { state.libraryText = e.target.value; clearTimeout(libraryTimer); libraryTimer = setTimeout(() => findLibrary(0), 200); } }),
      l && h("select", { id: "libdomain", "aria-label": "Section", onchange: e => { state.libraryDomain = e.target.value; findLibrary(0); } }, h("option", { value: "" }, "All sections"), l.domains.map(d => h("option", { value: d.id, selected: d.id === state.libraryDomain }, `${d.title} (${d.count})`)))),
    !l ? h("p.empty", {}, "Loading…") : h("div.sheet", {}, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, plural(l.total, "item")), h("th", {}, "Version"), h("th", {}, "Source"), h("th", {}, "Where"))), h("tbody", {}, l.rows.map(r => h("tr", {}, h("td.name", {}, h("b", {}, r.name), h("p", {}, r.notes)), h("td.meta", {}, r.version || ""), h("td.meta", {}, r.source), h("td", {}, h("span.path", {}, r.path || ""))))))),
    l && l.rows.length < l.total && h("p.empty", {}, h("button.btn", { onclick: () => { if (l.about === state.libraryText + "\n" + state.libraryDomain) findLibrary(l.rows.length); } }, `Show more (${(l.total - l.rows.length).toLocaleString()} left)`))];
}

// ------------------------------------------------------------------ upkeep: updates, safety, usage, changes, setups
const updatesFound = () => state.data.items.flatMap(item => item.placements.filter(p => p.update).map(p => ({ item, p })));
const updateText = p => (p.update.have ? `${p.update.have} → ` : "") + p.update.latest;
const risky = () => state.data.items.filter(i => i.kind === "mcp").flatMap(item => item.placements.filter(p => p.risks && !isOld(p)).map(p => ({ item, p })));
const daysAgo = date => Math.floor((Date.now() - new Date(date + "T12:00:00")) / 864e5);
const watched = () => !!state.data.usageSince && daysAgo(state.data.usageSince) > 30;      // before that, nobody can say what was not used for a month
const isNew = item => { const dates = item.placements.map(p => p.added).filter(Boolean); return dates.some(date => daysAgo(date) <= 30); };
const idle = item => item.tracked && (item.used ? daysAgo(item.used.last) > 30 : watched() && !isNew(item));
const testable = p => p.mcp && p.enabled !== false && p.status !== "broken" && !(p.lock && (p.runs || "").startsWith("./"));      // those only start inside their own app
const TEST = { ok: ["good", "Works"], "sign-in": ["warn", "Needs sign-in"], failed: ["bad", "Not working"], unknown: ["", "Can’t be tested here"] };
const testTag = t => t && h(`span.tag.${TEST[t.state][0]}`, { title: t.note }, TEST[t.state][1]);
const costText = item => { const c = item.cost; return !c ? null : c.tools ? `Its tool list is about ${c.tools.toLocaleString()} tokens` : (c.always ? `About ${c.always.toLocaleString()} tokens in every conversation` : "None until you call it") + `, ${c.used.toLocaleString()} when used`; };
const riskNotes = p => !p.risks ? [] : [p.risks.keys && `Written in this file in plain text: ${p.risks.keys.join(", ")}.`, p.risks.git && "This file is kept in git, so anyone who gets the repository gets the key.", p.risks.open && `Other accounts on this ${PC} can read this file.`,
  p.risks.unpinned && `Downloads ${p.risks.unpinned.name} without a fixed version, so the code it runs can change by itself.`, p.risks.unencrypted && "Its address is not encrypted (http), so others on the network could read what it sends."].filter(Boolean);

function upkeep() {
  const d = state.data, updates = updatesFound(), risks = risky().filter(r => !r.item.bundle), unused = d.items.filter(i => idle(i) && !i.bundle && i.placements.some(p => !isOld(p))), day = Date.now() - 864e5, recent = d.changes.filter(c => new Date(c.time) > day);
  const row = (route, title, about) => h("li", {}, h("div.grow", {}, h("b", {}, title), h("p", {}, about)), h("a.btn.small", { href: "#/" + route }, "Open"));
  return h("section.section", {}, h("h2", {}, "Upkeep"), h("ul.rows", {},
    row("updates", updates.length ? `${plural(updates.length, "update")} available` : "Updates", d.times.updates ? `Checked ${ago(d.times.updates)}.` : `Not checked yet, apart from what ${LINUX ? "Ubuntu" : "Homebrew"} already knows.`),
    row("safety", risks.length ? `${plural(risks.length, "server setting")} to look at` : d.times.ai ? "Safety check: nothing found" : "Safety check: still looking", "Keys in plain text, and servers whose code can change by itself."),
    row("usage", `${plural(unused.length, "item")} not used in the last 30 days`, "Skills, servers and agents that Claude Code or Codex load but have not used."),
    row("cleanup", cleanable().length ? `${plural(cleanable().length, "item")} you could remove` : d.times.ai ? "Nothing to clean up" : "Clean up: still looking", "Leftovers, broken links and things nothing has used, in groups to go through."),
    row("disk", "Disk space", "What developer tools and leftovers take up, and what can safely go."),
    d.iconOff && h("li", {}, h("div.grow", {}, h("b", {}, "The icon in the top bar is off"), h("p", {}, "It shows whether all is well, and keeps the panel at hand when its window is closed.")), h("button.btn.small", { type: "button", onclick: async () => { await api("icon", {}); await load(); render(); toast("It appears within a minute"); } }, "Turn it on")),
    row("checkup", d.checkup.schedule ? "Weekly check-up is on" : "Weekly check-up is off", d.checkup.last ? `Last one ${new Date(d.checkup.last.time).toLocaleDateString()}: ${d.checkup.last.found.length ? plural(d.checkup.last.found.length, "thing") + " to look at" : "nothing found"}.` : "Turn it on to be told about updates, exposed keys and broken servers."),
    row("changes", recent.length ? `${plural(recent.length, "change")} in the last day` : "No changes in the last day", `What was added, removed or changed on this ${PC}, here or by other apps.`)));
}

function updatesPage() {
  const d = state.data, found = updatesFound(), ready = found.filter(f => !f.p.update.blocked), checking = d.scanning.includes("updates");
  const tick = (id, on) => { on ? state.ticks.add(id) : state.ticks.delete(id); state.routine.delete(id); render(); };
  for (const id of [...state.ticks]) if (!ready.some(f => f.p.id === id)) state.ticks.delete(id);
  const easy = ready.filter(f => f.p.update.bulk);
  return [head("Updates", `Newer versions of your developer tools, ${LINUX ? "apps" : "Mac apps"}, skills and Claude Code plugins.`,
      lookButton(),
      state.ticks.size > 0 && h("button.btn", { onclick: () => confirmPlan({ action: "update", ids: [...state.ticks], routine: [...state.ticks].filter(id => state.routine.has(id)) }, "Update") }, `Update ${state.ticks.size} ticked…`),
      h("button.btn.primary", { disabled: !ready.length || state.weighing, onclick: updateAll }, state.weighing ? "Working out the steps…" : "Update everything safely…")),
    h("p.hint", {}, d.times.updates ? `Checked ${ago(d.times.updates)}.` : `Not checked yet. This list only has what ${LINUX ? "Ubuntu" : "Homebrew"} already knows.`, LINUX ? " Checking looks up each tool’s name in npm, PyPI, crates.io or NuGet, asks Snap and Flatpak, and downloads your skills’ repositories." : " Checking looks up each tool’s name in Homebrew, npm, PyPI, crates.io or NuGet, reads the version lists some Mac apps publish, and downloads your skills’ repositories.", d.missed.length > 0 && ` Could not check: ${d.missed.join(", ")}.`),
    selfNote(true),
    ubuntuUpdates(),
    easy.length > 1 && h("div.filters", {}, h("label.check", {}, h("input", { type: "checkbox", id: "allupdates", checked: easy.every(f => state.ticks.has(f.p.id)), onchange: e => { for (const f of easy) for (const set of [state.ticks, state.routine]) e.target.checked ? set.add(f.p.id) : set.delete(f.p.id); render(); } }), `Tick all ${easy.length} routine updates`)),
    found.length ? h("ul.rows", {}, found.map(({ item, p }) => h("li", {}, h("input", { type: "checkbox", id: "u" + p.id, disabled: !!p.update.blocked, checked: state.ticks.has(p.id), "aria-label": `Tick ${item.name}`, onchange: e => tick(p.id, e.target.checked) }),
      h("div.grow", {}, h("b", {}, called(item)), " ", h("span.tag", {}, item.manager ? MANAGER[item.manager] : KIND[item.kind]), " ", p.update.edited && h("span.tag.warn", {}, "You changed your copy"), h("p", {}, updateText(p), item.source && item.kind === "skill" && ` from ${item.source}`, p.update.blocked && `. ${p.update.blocked}`)),
      item.kind === "skill" && h("button.btn.small", { onclick: () => seeUpdate(item, p) }, "See what changed"), item.kind === "macapp" && p.update.blocked && item.manager !== "cask" && h("button.btn.small", { onclick: () => launch(item, p, true) }, item.manager === "mas" ? "App Store" : "Open the app"), h("button.btn.small", { onclick: () => openItem(item.id) }, item.kind === "macapp" ? "Details" : "Open"))))
      : h("div.sheet", {}, h("p.empty", {}, checking ? "Checking. This can take a minute." : d.times.updates ? "Everything that could be checked is up to date." : "Nothing on the list yet."))];
}
function ubuntuUpdates() {
  const u = state.data.managers.ubuntu;
  if (!u || (!u.updates && !u.restart)) return null;
  return h("p.note.plain", {}, u.updates > 0 && `Ubuntu itself has ${plural(u.updates, "more update")}${u.date ? `, as of ${ago(u.date)}` : ""}. The panel leaves those to Ubuntu. `, u.updates > 0 && !u.updater && "Run in Terminal: sudo apt update, and then sudo apt upgrade. ",
    u.restart && "Ubuntu wants a restart to finish earlier updates. ", u.updates > 0 && u.updater && h("button.btn.small", { type: "button", onclick: () => api("updater", {}).catch(e => toast(e.message)) }, "Open Software Updater"));
}
async function updateAll() { state.weighing = true; render(); try { await confirmPlan({ action: "update_all" }, "Update"); } finally { state.weighing = false; render(); } }
// ------------------------------------------------------------------ disk space
const DISK = [["left", "Left behind", "Nothing uses these any more. They are deleted for good."], ["again", "Fetched or made again when needed", "Clearing these is safe. The next install or build takes a little longer, because it downloads them again."],
  ["projects", "Packages of projects you have not touched for 90 days", "Your own files stay. The lock file in each project brings back the same packages."], ["shown", "Big things the panel leaves alone", "So you can see where the space went."]];
async function loadDisk(measure) {
  try {
    if (measure) await api("disk/measure", {});
    do { state.disk = await api("disk"); if (state.route === "disk") render(); if (state.disk.measuring) await new Promise(r => setTimeout(r, 1500)); } while (state.disk.measuring && state.route === "disk");
    if (!state.disk.when && !measure) return loadDisk(true);
  } catch (error) { toast(error.message); }
}
function diskPage() {
  const k = state.disk, top = (...more) => head("Disk space", "What developer tools and leftovers take up, and what of it can safely go.", ...more);
  if (!k?.when) return [top(), h("div.sheet", {}, h("p.empty", {}, "Measuring. The first time takes about a minute."))];
  state.space ??= new Set(k.rows.filter(r => r.tick && !r.why).map(r => r.id));
  const can = k.rows.filter(r => r.group !== "shown" && !r.why), chosen = can.filter(r => state.space.has(r.id)), sum = rows => rows.reduce((s, r) => s + (r.size || 0), 0), used = k.total - k.free;
  const flip = (id, on) => { on ? state.space.add(id) : state.space.delete(id); render(); };
  const line = r => h("li", {}, r.group !== "shown" && h("input", { type: "checkbox", id: "d" + r.id, disabled: !!r.why, checked: !r.why && state.space.has(r.id), "aria-label": `Tick ${r.name}`, onchange: e => flip(r.id, e.target.checked) }),
    h("div.grow", {}, h("b", {}, r.name), h("p", {}, r.about), r.why && h("p", {}, `Left out: ${r.why[0].toLowerCase() + r.why.slice(1)}.`), r.paths?.length > 0 && h("p.path", {}, r.paths.join(", "))), h("span.size", {}, r.size == null ? "Too big to measure" : bytes(r.size)));
  return [top(h("button.btn", { disabled: k.measuring, onclick: () => { state.space = null; loadDisk(true); } }, k.measuring ? "Measuring…" : "Measure again"),
      h("button.btn.primary", { disabled: !chosen.length || k.measuring, onclick: () => confirmPlan({ action: "clear_space", ids: chosen.map(r => r.id) }, "Clear") }, chosen.length ? `Clear ${bytes(sum(chosen))}…` : "Tick what to clear")),
    h("div.meter", { role: "img", "aria-label": `${bytes(k.free)} free of ${bytes(k.total)}` }, h("i", { style: `width:${(100 * used / k.total).toFixed(1)}%` })),
    h("p.hint", {}, h("b", {}, `${bytes(k.free)} free`), ` of ${bytes(k.total)}. You can clear up to ${bytes(sum(can)) || "nothing"} here. Measured ${ago(k.when)}.`),
    DISK.map(([id, title, about]) => { const rows = k.rows.filter(r => r.group === id).sort((a, b) => !!a.why - !!b.why); return rows.length > 0 && h("section.section", {}, h("h2", {}, title), h("p.hint", {}, about), h("ul.rows", {}, rows.map(line))); }),
    can.length === 0 && h("div.sheet", {}, h("p.empty", {}, "Nothing worth clearing."))];
}

// ------------------------------------------------------------------ the projects on this computer
const LEVELS = { malware: "Harmful package", critical: "Critical", high: "High", medium: "Medium", low: "Low", unknown: "Not rated" };
const ofParts = (p, what) => p.parts.flatMap(q => q[what]);
const serious = p => ofParts(p, "risks").filter(r => ["malware", "critical", "high"].includes(r.level)).length;
const behindText = p => p.behind > 0 ? `${plural(p.behind, "change")} behind GitHub` : p.behind === -1 ? "Behind GitHub" : "";
async function loadCare(check) {
  try {
    if (check) await api("projects/check", check);
    do { const k = await api("projects" + (state.care?.when ? "?since=" + state.care.when : "")); state.care = k.same ? { ...state.care, ...k } : k; if (state.route === "care") render(); if (state.care.checking) await new Promise(r => setTimeout(r, 1200)); } while (state.care.checking && state.route === "care");
  } catch (error) { toast(error.message); }
}
const SENDS = "Looking does not change or run anything in your projects. To compare, the panel sends the names and versions of the public packages they use to the official package lists and to osv.dev, the public list of known security problems. Your code, project names and private packages are not sent. GitHub is asked where each branch is, and whether the Go and Swift packages it keeps are public. Other places where code is kept are not asked anything.";
function carePage() {
  const k = state.care, top = (...more) => head("Project updates", `The projects on this ${PC}: outdated packages, known security problems, and newer code on GitHub.`, ...more);
  if (!k) return [top()];
  if (state.arg) { const p = k.projects.find(x => x.id === state.arg); return p ? oneProject(k, p) : [top(h("a.btn", { href: "#/care" }, "All projects")), h("div.sheet", {}, h("p.empty", {}, "This project is not in the list any more."))]; }
  const working = k.checking && h("p.note.plain", { role: "status" }, k.doing || "Checking", "…");
  if (!k.when) return [top(h("button.btn.primary", { disabled: k.checking, onclick: () => loadCare({}) }, "Check my projects")), working, h("p.hint", {}, SENDS), h("p.hint", {}, `It looks in ${k.looked.join(", ")}. The first time takes a minute or two.`)];
  const theirs = p => !!p.lock || p.mine === false || p.older, ready = p => k.kept[p.id]?.state === "ready", views = { all: ["All", () => true], risks: ["Security problems", p => ofParts(p, "risks").length], updates: ["Newer packages", p => ofParts(p, "outdated").length], behind: ["Behind GitHub", p => p.behind], ready: ["Update ready", ready] };
  const view = views[state.view] ? state.view : "all", text = state.text.toLowerCase(), list = k.projects.filter(p => views[view][1](p) && (p.name + p.path).toLowerCase().includes(text)).sort((a, b) => ready(b) - ready(a) || theirs(a) - theirs(b) || serious(b) - serious(a) || ofParts(b, "risks").length - ofParts(a, "risks").length || ofParts(b, "outdated").length - ofParts(a, "outdated").length || a.name.localeCompare(b.name));
  return [top(h("button.btn.primary", { disabled: k.checking, onclick: () => loadCare({}) }, k.checking ? "Checking…" : "Check again")), working, k.missed.map(m => h("p.note", {}, m + ".")),
    h("p.hint", {}, `${plural(k.projects.length, "project")}. Checked ${ago(k.when)}. Nothing here is part of “Update everything”: you update one project at a time.`),
    h("div.steps-nav", {}, Object.entries(views).map(([id, [title, is]]) => h("button", { "aria-pressed": String(view === id), onclick: () => { state.view = id; render(); } }, h("b", {}, title), h("small", {}, plural(k.projects.filter(is).length, "project"))))),
    h("div.filters", {}, h("input.narrow", { type: "search", id: "careText", placeholder: "Search projects", "aria-label": "Search projects", value: state.text, oninput: e => { state.text = e.target.value; render(); } })),
    list.length ? h("ul.rows", {}, list.map(p => h("li", {}, h("div.grow", {}, h("a", { href: "#/care/" + p.id }, h("b", {}, p.name)), " ", h("span.tags", {}, careTags(k, p)), h("p", {}, p.path)), h("a.btn", { href: "#/care/" + p.id }, "Open")))) : h("div.sheet", {}, h("p.empty", {}, "Nothing here.")),
    h("section.section", {}, h("h2", {}, "Where it looks"), h("p.hint", {}, `In every folder of your home folder: ${k.looked.join(", ")}. A project is a git repository, or a folder with a list of packages.`),
      h("p.hint", {}, `Left out: ${k.older || !k.olderPlaces.length ? "" : k.olderPlaces.join(", ") + " (you can add these), "}hidden folders and your Library, where apps keep their own files, cloud folders, other disks, and test, sample and archive folders inside a project. Docker images and GitHub Actions are not checked.`),
      k.cloud?.length > 0 && h("details", {}, h("summary", {}, `${plural(k.cloud.length, "project")} partly in iCloud, left out because looking would download them`), h("ul.rows.tight", {}, k.cloud.map(path => h("li", {}, h("span.path", {}, path))))),
      k.olderPlaces.length > 0 && h("label.check", {}, h("input", { type: "checkbox", id: "careOlder", checked: k.older, disabled: k.checking, onchange: e => loadCare({ older: e.target.checked }) }), ` Also look in ${k.olderPlaces.join(", ")}. This can take ten minutes`), h("p.hint", {}, SENDS))];
}
const notAsked = p => p.parts.reduce((n, q) => n + (q.unasked || 0), 0);
function careTags(k, p) {
  const risks = ofParts(p, "risks"), newer = ofParts(p, "outdated"), bad = serious(p);
  return [k.kept[p.id]?.state === "ready" && h("span.tag.good", {}, "Update ready"), risks.length > 0 && h("span.tag" + (bad ? ".bad" : ".warn"), {}, bad ? `Serious security problems in ${plural(bad, "package")}` : `Security problems in ${plural(risks.length, "package")}`), newer.length > 0 && h("span.tag", {}, plural(newer.length, "newer package")),
    p.behind ? h("span.tag.warn", {}, behindText(p)) : null, p.mine === false && h("span.tag", {}, "Probably someone else’s"), !p.git && h("span.tag", {}, "Not in git"), p.older && h("span.tag", {}, "Older folder"), p.lock && h("span.tag", {}, "Protected"), p.stale && h("span.tag.warn", {}, "Security not checked"), notAsked(p) > 0 && h("span.tag.warn", {}, "Not all versions checked"), !risks.length && !newer.length && !p.behind && !p.stale && !notAsked(p) && h("span.tag", {}, !p.parts.length ? "No packages" : p.parts.every(q => !q.file || (q.private && !q.count)) ? "Could not be looked up" : "Nothing to do")];
}
function oneProject(k, p) {
  const kept = k.kept[p.id], can = p.parts.filter(q => !q.cannot && (q.outdated.some(o => o.small) || fixable(q).length)), several = p.parts.length > 1, weight = q => 1000 * q.risks.filter(r => ["malware", "critical", "high"].includes(r.level)).length + 10 * q.risks.length + q.outdated.length;
  const plan = (action, verb, more) => confirmPlan({ action, id: p.id, ...more }, verb), untested = can.filter(q => !q.tests), free = !k.checking && kept?.state !== "ready", parts = [...p.parts].sort((a, b) => weight(b) - weight(a)), idle = parts.filter(q => !weight(q)), buttons = q => updateButtons(q, plan, free);
  return [head(p.name, `${p.path}${p.branch ? `, on ${p.branch}` : ""}. Checked ${ago(p.checked)}.`, h("a.btn", { href: "#/care" }, "All projects"), h("button.btn", { disabled: k.checking, onclick: () => loadCare({ id: p.id }) }, k.checking ? "Checking…" : "Check again"), !several && can.map(buttons)),
    k.checking && h("p.note.plain", { role: "status" }, k.doing || "Checking", "…"), p.stale && h("p.note", {}, "The list of known security problems did not answer at this check. What you see about security is from an earlier check, and new problems may be missing."), p.lock && h("p.note.plain", {}, p.lock + ". The panel only looks at it."),
    kept?.state === "ready" && readyUpdate(p, kept, plan), kept?.state === "used" && h("p.note.good", {}, `The update from ${new Date(kept.when * 1000).toLocaleDateString()} is in ${kept.on}. You can undo that from Activity as long as nothing else was committed after it.`),
    untested.length > 0 && free && h("p.note", {}, h("b", {}, "No tests. "), untested.length === can.length ? "This project has no tests that the panel can run, so after an update nobody can tell whether it still works." : `These parts have no tests, so after an update nobody can tell whether they still work: ${untested.map(q => q.dir === "." ? q.file : q.dir).join(", ")}.`),
    h("section.section", {}, h("h2", {}, "Your code and GitHub"), h("ul.rows", {}, h("li", {}, h("div.grow", {}, h("b", {}, !p.git ? "Not in git" : !p.remote ? "Only on this " + PC : p.behind ? behindText(p) : p.behind === 0 ? "You have the newest code" : "Could not be compared"),
      h("p", {}, [p.remote && `It comes from ${p.remote}.`, p.why && p.why + ".", p.behind ? "Someone changed the code since you last got it. Getting that code is up to you: the panel does not change your files for it." : "", p.ahead > 0 && `You have ${plural(p.ahead, "change")} that GitHub does not have.`, p.changed > 0 && `${plural(p.changed, "file")} changed and not committed yet.`, p.mine === false && "You have no commits of your own in it, so it is probably someone else’s project.", p.copies.length > 0 && `You have the same project in ${p.copies.join(", ")} too.`].filter(Boolean).join(" ")))))),
    p.unread.length > 0 && h("p.note", {}, `Could not be read: ${p.unread.join(", ")}.`), p.parts.length === 0 && h("div.sheet", {}, h("p.empty", {}, "This project has no list of packages that the panel knows.")), parts.filter(q => weight(q) || !several).map(q => onePart(p, q, several, several && can.includes(q) && buttons(q))),
    several && idle.length > 0 && h("details", {}, h("summary", {}, `${plural(idle.length, "part")} with nothing to do`), idle.map(q => onePart(p, q, true)))];
}
const fixable = q => q.risks.filter(r => r.small && (!["bun", "requirements"].includes(q.kind) || r.direct));
const updateButtons = (q, plan, free) => [fixable(q).length > 0 && h("button.btn", { disabled: !free, onclick: () => plan("project_update", "Update", { mode: "fixes", parts: [q.id] }) }, "Only security fixes…"), h("button.btn.primary", { disabled: !free, onclick: () => plan("project_update", "Update", { mode: "small", parts: [q.id] }) }, "Update in small steps…")];
function readyUpdate(p, kept, plan) {
  const line = m => h("li", {}, h("div.grow", {}, h("b", {}, m.name), " ", `${m.from || "new"} → ${m.to || "not needed any more"}`, " ", m.big && h("span.tag.warn", {}, "Big step"))), big = kept.moved.filter(m => m.big), rest = kept.moved.filter(m => !m.big);
  return h("section.section", {}, h("h2", {}, "An update is ready"), h(`p.note${kept.proof === "passed" ? ".good" : ""}`, {}, kept.said.map(s => (kept.said.length > 1 ? s.where + ": " : "") + s.said + ".").join(" ")), kept.left.length > 0 && h("p.note", {}, "Left out: " + kept.left.map(x => `${x.where}: ${x.said}`).join(". ") + "."),
    h("p.hint", {}, `${plural(kept.moved.length, "package")} on the branch ${kept.branch}, made ${ago(kept.when)}. Your files have not changed yet.`),
    h("div.filters", {}, h("button.btn.primary", { onclick: () => plan("project_use", "Put it in") }, "Put it in my project…"), h("button.btn", { onclick: () => plan("project_drop", "Throw away") }, "Throw it away…")),
    big.length > 0 && h("ul.rows.tight", {}, big.map(line)), rest.length > 0 && h("details", {}, h("summary", {}, `Show ${big.length ? "the other " : ""}${plural(rest.length, "package")}`), h("ul.rows.tight", {}, rest.map(line))));
}
function onePart(p, q, several, buttons) {
  const smalls = q.outdated.filter(o => o.small), bigs = q.outdated.filter(o => o.latest !== o.small), risks = q.risks, folded = (list, first, name) => [h("ul.rows", {}, list.slice(0, first)), list.length > first && h("details", {}, h("summary", {}, `Show ${list.length - first} more ${name}`), h("ul.rows", {}, list.slice(first)))];
  const risk = r => h("li", {}, h("div.grow", {}, h("b", {}, r.name), ` ${r.have} `, h(`span.tag${["malware", "critical", "high"].includes(r.level) ? ".bad" : ".warn"}`, {}, LEVELS[r.level]), r.dev && [" ", h("span.tag", {}, "Only while developing")],
    h("p", {}, r.summary ? r.summary + (/[.!?]$/.test(r.summary) ? "" : ".") : "No description.", r.count > 1 && ` And ${r.count - 1} more.`),
    h("p", {}, r.level === "malware" ? "This version is known to be harmful. Do not install or run this project before it is replaced." : r.fixed && !r.direct ? `Fixed in ${r.fixed}. Another package brings this one along, so it moves when that one allows it.` : r.fixed && r.small ? `Fixed in ${r.fixed}, which is a small step.` : r.fixed ? `Fixed in ${r.fixed}, which is a big step: the code may have to be adapted.` : "There is no fixed version yet.", !r.all && r.fixed && " That does not fix all of them.")), h("a", { href: "https://osv.dev/vulnerability/" + encodeURIComponent(r.problems[0].see), target: "_blank", rel: "noreferrer" }, "Read more"));
  const newer = (o, to) => h("li", {}, h("div.grow", {}, h("b", {}, o.name), ` ${o.have} → ${to}`));
  return h("section.section", {}, h("h2", {}, several ? `${q.label}: ${q.dir === "." ? "main folder" : q.dir}` : q.label), h("p.hint", {}, q.file ? `${q.private ? "Packages" : plural(q.count, "package")} in ${q.file}. ${q.tests ? "It has tests." : ["npm", "PyPI", "Go", "crates.io"].includes(q.eco) ? "It has no tests that the panel can run." : ""}` : `${plural(q.folders || 1, "folder")} with a list of packages, but no lock file.`), buttons && h("div.filters", {}, buttons),
    q.private && h("p.note.plain", {}, q.private + ". The panel never sends names that could be private."),
    q.cannot && (q.outdated.length > 0 || risks.length > 0 || !q.file) && !p.lock && h("p.note.plain", {}, `Only checked, not updated here: ${q.cannot[0].toLowerCase() + q.cannot.slice(1)}.`),
    risks.length > 0 && [h("h3", {}, `Known security problems (${risks.length})`), h("p.hint", {}, "Someone reported a weakness in these versions. That does not mean that your project was attacked, or that it uses the weak part."), folded(risks.map(risk), 6, "problems")],
    smalls.length > 0 && [h("h3", {}, `Small steps (${smalls.length})`), h("p.hint", {}, "Fixes and additions that should not change how the package works. Low risk, and tests catch most surprises."), folded(smalls.map(o => newer(o, o.small)), 5, "packages")],
    bigs.length > 0 && [h("h3", {}, `Big steps (${bigs.length})`), h("p.hint", {}, "These packages changed how they work, so your code may have to change too. The panel does not do that. A request for Claude Code does it one package at a time, with your say."), h("div.filters", {}, h("button.btn", { onclick: () => copyRequest(p, q, bigs) }, "Copy a request for Claude Code")), folded(bigs.map(o => newer(o, o.latest)), 5, "packages")],
    q.hidden > 0 && h("p.note.plain", {}, `${plural(q.hidden, "package")} could be private, so ${q.hidden === 1 ? "it was" : "they were"} not looked up.`),
    q.unasked > 0 && h("p.note", {}, `The list of packages did not answer for ${plural(q.unasked, "package")}, so something newer may be missing. Check again later.`),
    q.file && !risks.length && !q.outdated.length && !q.unasked && h("p.hint", {}, q.count ? (p.stale ? "Nothing newer." : `No known security problems, and nothing newer${q.hidden ? " in the others" : ""}.`) : "It uses no packages."));
}
async function copyRequest(p, q, bigs) {
  const text = `In the project ${p.path}${q.dir === "." ? "" : ", folder " + q.dir}, some packages (${q.label}) are a big version behind:\n${bigs.map(o => `- ${o.name}: ${o.have} now, ${o.latest} is the newest`).join("\n")}\n\nWork on a new git branch and leave my uncommitted changes alone. Take one package at a time: read its release notes, change the code where that is needed, and run the tests before and after. Stop and ask me when a package can't be updated without changing how the project behaves. Explain at the end in plain words what changed and what I should try myself.`;
  try { await navigator.clipboard.writeText(text); toast("Copied. Paste it in Claude Code, in this project"); } catch { openDialog("A request for Claude Code", "Copy this text.", [h("pre", {}, text)], [h("button.btn.primary", { type: "button", onclick: closeDialog }, "Close")]); }
}

const diffView = (files, first, second) => files.length ? files.map(f => h("div", {}, h("h3", {}, f.file, " ", f.state !== "differs" && h("span.tag", {}, f.state === "only-first" ? first : second)), f.note && h("p.note", {}, f.note), f.lines && h("pre.diff", {}, f.lines.map(l => h("span" + (l[0] === "+" ? ".add" : l[0] === "-" ? ".del" : l[0] === "@" ? ".at" : ""), {}, l + "\n"))), f.state === "differs" && !f.lines && !f.note && h("p", {}, "This file is not text, so its changes can’t be shown."))) : h("p", {}, "These two are the same.");
async function seeUpdate(item, p) {
  try { const at = turn, { files } = await api("compare?update=" + p.id); if (at !== turn || busy) return; openDialog(`What changed in ${item.name}`, "Lines with a minus are in your copy now. Lines with a plus are in the newer one.", [h("div.stack", {}, diffView(files, "Removed", "New file"))], [cancel(), !p.update.blocked && h("button.btn.primary", { type: "submit" }, "Review the update")], () => confirmPlan({ action: "update", ids: [p.id] }, "Update")); } catch (error) { toast(error.message); }
}
function compareCopies(item) {
  const copies = item.placements.filter(p => p.hash && p.status !== "broken" && !p.link && !isOld(p)), versions = [...new Map(copies.map(p => [p.hash, p])).values()];
  if (versions.length < 2) return openItem(item.id);
  const label = p => `${p.path}${p.modified ? `, changed ${p.modified}` : ""}`, option = p => h("option", { value: p.id }, label(p));
  const keep = h("select", { onchange: () => fill() }, versions.map(option)), other = h("select", { onchange: () => show() }), diff = h("div.stack", {}, "Comparing…"), list = h("div.pick"), chosen = new Set();
  let turn = 0;
  const show = async () => { const mine = ++turn; diff.replaceChildren("Comparing…"); let found; try { found = [diffView((await api(`compare?a=${other.value}&b=${keep.value}`)).files, "Only in the other one", "Only in the version you keep")].flat(); } catch (error) { found = [error.message]; } if (mine === turn) diff.replaceChildren(...found); };
  const fill = () => {
    const kept = copies.find(p => p.id === keep.value), rest = copies.filter(p => p.hash !== kept.hash);
    other.replaceChildren(...versions.filter(p => p.hash !== kept.hash).map(option)); chosen.clear();
    list.replaceChildren(...rest.map(p => { if (!p.lock && p.scope === "user") chosen.add(p.id); return h("label", {}, h("input", { type: "checkbox", disabled: !!p.lock, checked: chosen.has(p.id), onchange: e => e.target.checked ? chosen.add(p.id) : chosen.delete(p.id) }), h("span.path", {}, p.path), h("small", {}, p.lock || (p.project ? `Project: ${p.folder}` : "Computer-wide"))); }));
    show();
  };
  openDialog(`Compare copies of ${item.name}`, "Pick the version to keep, check the differences, then choose which copies it replaces.", [field("Keep this version", keep), field("Compare it with", other, "Plus: only in the version you keep. Minus: only in the other one."), diff, h("fieldset", {}, h("legend", {}, "Replace these copies with it"), list)],
    [cancel(), h("button.btn.primary", { type: "submit" }, "Review")], () => { if (!chosen.size) throw new Error("Tick at least one copy to replace"); return confirmPlan({ action: "align", id: keep.value, ids: [...chosen] }, "Replace"); });
  fill();
}

function safetyPage() {
  const all = risky(), mine = all.filter(r => !r.item.bundle), theirs = all.filter(r => r.item.bundle);
  const order = r => (r.p.risks.git ? 0 : r.p.risks.open ? 1 : r.p.risks.keys ? 2 : 3);
  const row = ({ item, p }) => h("li", {}, h("div.grow", {}, h("b", {}, item.name), " ", h("span.tags", {}, p.risks.git && h("span.tag.bad", {}, "Key kept in git"), p.risks.open && h("span.tag.warn", {}, "Others can read it"), p.risks.keys && !p.risks.git && !p.risks.open && h("span.tag", {}, "Key in plain text"), p.risks.unpinned && h("span.tag.warn", {}, "Can change by itself"), p.risks.unencrypted && h("span.tag.warn", {}, "Not encrypted")),
    riskNotes(p).map(n => h("p", {}, n)), h("span.path", {}, p.path)),
    p.risks.open && h("button.btn.small", { onclick: () => confirmPlan({ action: "protect", id: p.id }, "Make private") }, "Make private…"), p.risks.unpinned?.canPin && !p.lock && h("button.btn.small", { onclick: () => confirmPlan({ action: "pin", id: p.id }, "Keep it there") }, "Fix the version…"), h("button.btn.small", { onclick: () => openItem(item.id) }, "Open"));
  return [head("Safety check", "Looks at every MCP server’s settings for keys in plain text and for code that can change without you noticing."),
    mine.length ? h("ul.rows", {}, mine.sort((a, b) => order(a) - order(b)).map(row)) : h("div.sheet", {}, h("p.empty", {}, "Nothing to look at.")),
    mine.some(r => r.p.risks.keys) && h("p.hint", {}, "Most apps can only read keys from these files, so a key in plain text is common. It matters most when the file is shared or kept in git. If a key was ever in git, replace it where it was issued: deleting the line does not remove it from the history."),
    theirs.length > 0 && h("details.section", {}, h("summary", {}, `${theirs.length} more from plugins and apps, which you can’t change here`), h("ul.rows", {}, theirs.map(row)))];
}

function usagePage() {
  const d = state.data, kinds = state.kind ? [state.kind] : ["skill", "mcp", "agent", "plugin"], here = i => i.placements.some(p => !isOld(p) && p.enabled !== false);
  const all = d.items.filter(i => kinds.includes(i.kind) && here(i)), views = { idle: i => idle(i), used: i => i.used && !idle(i), none: i => !i.tracked && !i.used, all: () => true };
  const size = i => i.cost?.always || i.cost?.tools || 0, rows = all.filter(views[state.lately]).sort((a, b) => state.lately === "used" ? b.used.count - a.used.count : size(b) - size(a));
  const claude = d.items.filter(i => i.kind === "skill" && i.placements.some(p => p.scope === "user" && p.enabled !== false && p.apps.some(a => a.id === "claude-code"))), sum = list => list.reduce((n, i) => n + (i.cost?.always || 0), 0);
  const seg = (value, label) => h("button", { type: "button", "aria-pressed": String(state.lately === value), onclick: () => { state.lately = value; render(); } }, label);
  return [head("What you use", `From the records Claude Code and Codex keep on this ${PC}${d.usageSince ? `, which go back to ${d.usageSince}` : ""}. Other apps keep no record the panel can read, so things only they load are under “No record”.`),
    claude.length > 0 && h("p.note.plain", {}, `Claude Code loads ${plural(claude.length, "skill")} for the whole ${PC}. Their names and descriptions take up to about ${sum(claude).toLocaleString()} tokens of every conversation, and ${sum(claude.filter(idle)).toLocaleString()} of that is from skills with no use in the last 30 days. Tokens are how AI apps measure the space they have to think in; a word is a little more than one.`),
    h("div.filters", {}, h("div.seg", { role: "group", "aria-label": "Which to show" }, seg("idle", "Not used in 30 days"), seg("used", "Used"), seg("none", "No record"), seg("all", "All")),
      h("select", { id: "usekind", "aria-label": "Type", onchange: e => { state.kind = e.target.value; render(); } }, [["", "Every type"], ["skill", "Skills"], ["mcp", "MCP servers"], ["agent", "Agents"], ["plugin", "Plugins"]].map(([v, t]) => h("option", { value: v, selected: v === state.kind }, t)))),
    rows.length ? h("div.sheet", {}, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, plural(rows.length, "item")), h("th", {}, "Last used"), h("th.num", {}, "Times"), h("th", {}, "Space it takes"), h("th", {}, "From"))),
      h("tbody", {}, rows.slice(0, 600).map(i => h("tr", {}, nameCell(i), h("td.meta", {}, i.used?.last || (i.tracked ? "Not on record" : "")), h("td.num", {}, i.used?.count.toLocaleString() || ""), h("td.meta", {}, costText(i) || (i.kind === "mcp" ? "Test it to find out" : "")), h("td.meta", {}, i.bundle?.name || i.source || KIND[i.kind])))))) : h("div.sheet", {}, h("p.empty", {}, "Nothing here."))];
}

function changesPage() {
  const rows = state.data.changes.filter(c => state.mineToo || !c.by), days = Map.groupBy ? Map.groupBy(rows, c => new Date(c.time).toDateString()) : rows.reduce((m, c) => { const k = new Date(c.time).toDateString(); m.set(k, [...(m.get(k) || []), c]); return m; }, new Map());
  const word = { added: ["good", "Added"], removed: ["bad", "Removed"], changed: ["", "Changed"] }, itemOf = c => state.data.items.find(i => i.placements.some(p => p.id === c.place));
  return [head("What changed", "Differences between one scan and the next. The panel scans when it opens, after each change made here, and when you press Rescan."),
    h("div.filters", {}, h("label.check", {}, h("input", { type: "checkbox", id: "minetoo", checked: state.mineToo, onchange: e => { state.mineToo = e.target.checked; render(); } }), "Include changes made with this panel")),
    rows.length ? [...days].map(([day, list]) => h("section.section", {}, h("h2", {}, new Date(list[0].time).toLocaleDateString(undefined, { weekday: "long", month: "long", day: "numeric" })), h("ul.rows", {}, list.map(c => { const item = c.what !== "removed" && itemOf(c); return h("li", {}, h("div.grow", {}, h("b", {}, c.name), " ", h("span.tag", {}, KIND[c.kind]), " ", h("span.tag" + (word[c.what][0] && "." + word[c.what][0]), {}, word[c.what][1]),
      h("p", {}, [c.detail, c.by ? `Made here: ${c.by}` : "Not made with this panel", `seen ${new Date(c.time).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}`].filter(Boolean).join(" · ")), h("span.path", {}, c.path)), item && h("button.btn.small", { onclick: () => openItem(item.id) }, "Open")); }))))
      : h("div.sheet", {}, h("p.empty", {}, state.data.changes.length ? "Nothing here with this filter." : "Nothing has changed since the panel started keeping track."))];
}

function setupsPage() {
  const d = state.data;
  return [head("Setups", "Named sets of skills and servers that you can add to a project in one go. A setup remembers which items it holds, not their keys.", h("button.btn.primary", { onclick: () => editSetup() }, "New setup…")),
    d.setups.length ? h("ul.rows", {}, d.setups.map(s => h("li", {}, h("div.grow", {}, h("b", {}, s.name), h("p", {}, s.items.map((i, n) => [n > 0 && ", ", i.place ? i.name : h("span.tag.warn", {}, `${i.name} is gone`)]))),
      h("button.btn.small", { onclick: () => useSetup(s) }, "Add to a project…"), h("button.btn.small", { onclick: () => editSetup(s) }, "Edit…"), h("button.btn.small", { onclick: () => openDialog(`Delete ${s.name}?`, "This only deletes the setup. Skills and servers already added to projects stay there.", [], [cancel(), h("button.btn.danger", { type: "submit" }, "Delete")], async () => { await api("setups/delete", { id: s.id }); closeDialog(); await load(); render(); }) }, "Delete…"))))
      : h("div.sheet", {}, h("p.empty", {}, "No setups yet. Make one here, or open a project and choose “Save as a setup”."))];
}
function editSetup(setup) {
  const name = h("input", { type: "text", required: true, maxLength: 80, value: setup?.name || "", placeholder: "Web project" }), find = h("input", { type: "search", placeholder: "Filter", "aria-label": "Filter", oninput: () => fill() }), list = h("div.pick");
  const chosen = new Map((setup?.items || []).filter(i => i.place).map(i => [i.place, true])), gone = (setup?.items || []).map((i, n) => ({ ...i, n })).filter(i => !i.place), stay = new Set(gone.map(i => i.n));          // what is not here right now stays in the setup, unless it is unticked
  const rows = state.data.items.filter(i => ["skill", "mcp"].includes(i.kind)).flatMap(item => { const usable = item.placements.filter(p => ["ok", "off"].includes(p.status) && !isOld(p) && !keptByName(p)); if (!usable.length) return []; const p = usable.find(q => chosen.has(q.id)) || usable.find(q => q.scope === "user" && !q.link) || usable[0]; return [{ item, p }]; });
  const fill = () => { const words = find.value.toLowerCase(); list.replaceChildren(...rows.filter(({ item, p }) => chosen.has(p.id) || (item.name + " " + item.desc).toLowerCase().includes(words)).sort((a, b) => chosen.has(b.p.id) - chosen.has(a.p.id)).slice(0, 150).map(({ item, p }) => h("label", {}, h("input", { type: "checkbox", checked: chosen.has(p.id), onchange: e => e.target.checked ? chosen.set(p.id, true) : chosen.delete(p.id) }), h("span", {}, item.name, " ", h("span.tag", {}, KIND[item.kind])), h("small", {}, (item.bundle?.name ? item.bundle.name + ". " : "") + (item.desc || p.runs || "").slice(0, 120))))); };
  fill();
  openDialog(setup?.id ? `Edit ${setup.name}` : "New setup", null, [field("Name", name), h("fieldset", {}, h("legend", {}, "Skills and servers"), h("div.stack", {}, find, list)), gone.length > 0 && h("fieldset", {}, h("legend", {}, "Not here right now"), h("div.pick", {}, gone.map(i => h("label", {}, h("input", { type: "checkbox", checked: true, onchange: e => e.target.checked ? stay.add(i.n) : stay.delete(i.n) }), h("span", {}, i.name, " ", h("span.tag", {}, KIND[i.kind])), h("small", {}, "It works again in this setup once it is back in the same place")))))], [cancel(), h("button.btn.primary", { type: "submit" }, "Save")], async () => { await api("setups/save", { id: setup?.id, name: name.value, items: [...chosen.keys()], stay: [...stay] }); closeDialog(); await load(); location.hash = "#/setups"; render(); toast("Saved"); });
  name.focus();
}
function useSetup(setup) {
  const apps = state.data.apps.filter(a => a.installed && (a.projectSkills || a.projectMcp)), chosen = new Set();
  const project = h("select", { required: true }, h("option", { value: "" }, "Choose a project"), state.data.projects.filter(p => !p.archived).map(p => h("option", { value: p.path }, shortPlace(p.path))));
  openDialog(`Add ${setup.name} to a project`, "You see every step before anything changes.", [field("Project", project), h("fieldset", {}, h("legend", {}, "For these apps"), h("div.pick", {}, apps.map(a => h("label", {}, h("input", { type: "checkbox", onchange: e => e.target.checked ? chosen.add(a.id) : chosen.delete(a.id) }), h("span", {}, a.name), h("small", {}, [a.projectSkills, a.projectMcp].filter(Boolean).join(", "))))))],
    [cancel(), h("button.btn.primary", { type: "submit" }, "Review")], () => confirmPlan({ action: "apply_setup", setup: setup.id, targets: [...chosen].map(app => ({ app, project: project.value })) }, "Add"));
}

// ------------------------------------------------------------------ the look before installing
const LOOK = [["look", "Worth a second look"], ["runs", "What it can run"], ["reads", "What it can read"], ["connects", "What it connects to"]];
function lookReport(reports) {
  return h("div.look", {}, reports.map(r => h("section", {}, h("h3", {}, reports.length > 1 ? `Before you install ${r.name}` : "Before you install"), r.facts.length > 0 && h("ul.say", {}, r.facts.map(f => h("li", {}, f))),
    LOOK.map(([part, title]) => r[part].length > 0 && h(`div.part${part === "look" ? ".warned" : ""}`, {}, h("h4", {}, title), h("ul", {}, r[part].slice(0, 12).map(x => h("li", {}, x.text, x.where && h("span.path", {}, " ", x.where), x.quote && h("code.quote", {}, x.quote)))), r[part].length > 12 && h("p", {}, `and ${r[part].length - 12} more`))),
    r.unread?.length > 0 && h("p", {}, `Not looked through: ${r.unread.slice(0, 6).map(x => x.text).join(", ")}${r.unread.length > 6 ? ` and ${r.unread.length - 6} more` : ""}. So nobody can say what is in there.`),
    !r.look.length && !r.unread?.length && h("p", {}, "Nothing stood out."))), h("p.hint", {}, "This only reads what is written plainly in the files. It can’t prove that something is safe, so install from people you trust."));
}

// ------------------------------------------------------------------ plain words
const EXAMPLES = LINUX ? ["What do I have in Claude Code?", "Which skills do I never use?", "What needs updating?", "Which servers are not working?", "Install htop with apt", "What takes up space in my conversations?"] : ["What uses context7?", "Remove everything from Kiro", "Which skills do I never use?", "What needs updating?", "Put grill-me in Codex", "What takes up space in my conversations?"];
async function ask(text) {
  state.asked = text; state.ask = { waiting: true }; render();
  try { state.ask = await api("ask", { text }); } catch (error) { state.ask = { said: error.message, items: [] }; }
  if (state.route === "ask") render();
}
function askPage() {
  const a = state.ask, box = h("input", { type: "text", id: "askbox", maxLength: 300, placeholder: "What uses context7?", "aria-label": "Ask or say what to do", value: state.asked, oninput: e => { state.asked = e.target.value; } });
  const next = a && (a.plan ? ["Review the steps…", () => confirmPlan(a.plan, a.verb)] : a.fetch ? ["Look it up", async () => { try { toast("Looking it up…"); const at = turn, found = await api("skills/fetch", { source: a.fetch }); if (at === turn && !busy) pickSkills(found); } catch (error) { toast(error.message); } }]
    : a.open === "server" ? ["Add a server…", addServer] : a.open === "install" ? ["Install…", installMenu] : a.test ? ["Test them", async () => { for (const id of a.test) await runTest({ id }); await load(); location.hash = "#/mcp"; toast("Tested"); }] : a.go ? [({ updates: "Open Updates", activity: "Open Activity" })[a.go] || "Search instead", () => { state.text = a.text || ""; location.hash = "#/" + a.go; }] : null);
  return [head("Ask", "Ask a question or say what you want done. Nothing changes until you have seen the steps and agreed."),
    h("form.askform", { onsubmit: e => { e.preventDefault(); ask(box.value); } }, box, h("button.btn.primary", { type: "submit", disabled: a?.waiting }, a?.waiting ? "Thinking…" : "Ask")),
    !a && h("div.examples", {}, EXAMPLES.map(x => h("button.btn.small", { type: "button", onclick: () => ask(x) }, x))),
    a && !a.waiting && h("section.section", {}, h("div.answer", {}, h("p", {}, a.said), next && h(`button.btn.${a.verb === "Remove" ? "danger" : "primary"}`, { type: "button", onclick: next[1] }, next[0])),
      a.items.length > 0 && h("ul.rows", {}, a.items.map(r => { const item = state.data.byId.get(r.item); return item && h("li", {}, h("div.grow", {}, h("b", {}, item.name), " ", h("span.tag", {}, KIND[item.kind]), " ", status(item), h("p", {}, r.note || (item.desc || "").slice(0, 160))), h("button.btn.small", { onclick: () => openItem(item.id) }, "Open")); }))),
    h("p.hint", {}, LINUX ? "The panel understands common wordings. Nothing you type leaves this computer." : "Common wordings are understood directly. For others the panel asks Apple’s language model on this Mac, so nothing you type leaves it.")];
}

// ------------------------------------------------------------------ guided cleanup
const cleanable = () => state.data.cleanup.flatMap(g => g.items.filter(i => !i.kept));
function cleanupPage() {
  const groups = state.data.cleanup.filter(g => g.items.length), at = Math.min(state.group, Math.max(0, groups.length - 1)), group = groups[at];
  state.clean ??= new Set(groups.flatMap(g => g.items.filter(i => i.tick && !i.kept).flatMap(i => i.places)));
  const rows = cleanable(), chosen = rows.filter(r => r.places.some(p => state.clean.has(p))), ids = chosen.flatMap(r => r.places.filter(p => state.clean.has(p)));
  const top = head("Clean up", "Go through things that look unused, one group at a time. Tick what can go, then remove it all together. You can undo it afterwards.",
    h("button.btn.danger", { disabled: !chosen.length || ids.length > 200, onclick: () => confirmPlan({ action: "remove", ids }, "Remove") }, !chosen.length ? "Tick what can go" : ids.length > 200 ? `${ids.length} places ticked, at most 200 at once` : `Review removing ${chosen.length}…`));
  if (!group) return [top, h("div.sheet", {}, h("p.empty", {}, "Nothing to clean up."))];
  const flip = (row, on) => { for (const p of row.places) on ? state.clean.add(p) : state.clean.delete(p); render(); }, mine = group.items.filter(i => !i.kept), kept = group.items.filter(i => i.kept);
  const keep = async (row, on) => { try { for (const p of row.places) state.clean.delete(p); await api("cleanup/keep", { items: [row.item], keep: on }); await load(); render(); } catch (error) { toast(error.message); } };
  const line = row => h("li", {}, h("input", { type: "checkbox", id: "c" + row.places[0], checked: row.places.some(p => state.clean.has(p)), "aria-label": `Tick ${row.name}`, onchange: e => flip(row, e.target.checked) }),
    h("div.grow", {}, h("b", {}, row.name), " ", h("span.tag", {}, KIND[row.kind]), h("p", {}, row.why + "."), row.desc && h("p", {}, row.desc)), h("button.btn.small", { onclick: () => openItem(row.item) }, "Open"), h("button.btn.small", { onclick: () => keep(row, true) }, "Keep"));
  return [top, h("div.steps-nav", { role: "group", "aria-label": "Groups" }, groups.map((g, n) => { const ticked = g.items.filter(i => !i.kept && i.places.some(p => state.clean.has(p))).length; return h("button", { type: "button", "aria-pressed": String(n === at), onclick: () => { state.group = n; render(); } }, g.title, h("small", {}, ticked ? `${ticked} of ${g.items.length} ticked` : `${g.items.filter(i => !i.kept).length} to look at`)); })),
    h("section.section", {}, h("h2", {}, group.title), h("p.hint", {}, group.about),
      mine.length > 1 && h("div.filters", {}, h("label.check", {}, h("input", { type: "checkbox", id: "cleanall", checked: mine.every(i => i.places.every(p => state.clean.has(p))), onchange: e => { for (const i of mine) for (const p of i.places) e.target.checked ? state.clean.add(p) : state.clean.delete(p); render(); } }), `Tick all ${mine.length}`)),
      mine.length ? h("ul.rows", {}, mine.map(line)) : h("div.sheet", {}, h("p.empty", {}, "You chose to keep all of these.")),
      kept.length > 0 && h("details", {}, h("summary", {}, `${kept.length} you chose to keep`), h("ul.rows", {}, kept.map(row => h("li", {}, h("div.grow", {}, h("b", {}, row.name)), h("button.btn.small", { onclick: () => keep(row, false) }, "Suggest it again"))))),
      h("div.filters.after", {}, at > 0 && h("button.btn", { onclick: () => { state.group = at - 1; render(); } }, "Previous group"), at < groups.length - 1 && h("button.btn", { onclick: () => { state.group = at + 1; render(); $(".body").scrollTop = 0; } }, "Next group")))];
}

// ------------------------------------------------------------------ package managers
const placeOf = id => { for (const item of state.data.items) { const p = item.placements.find(q => q.id === id); if (p) return { item, p }; } return null; };
const COUNTS = { brew: "homebrew", cask: "macapps", npm: "node", pnpm: "node", bun: "node", uv: "python", pipx: "python", cargo: "tools", go: "tools", dotnet: "tools", mas: "macapps", npx: null, pip: null, apt: "apt", snap: "macapps", flatpak: "macapps", appimage: "macapps" };
function managersPage() {
  const d = state.data, m = d.managers, side = state.side, flip = (id, on) => { on ? side.add(id) : side.delete(id); render(); };
  const top = head("Package managers", `Everything that installs software on this ${PC}, in plain words. You don’t need to know these well: tick or press Update, and the panel uses the right one.`,
    h("button.btn", { disabled: d.scanning.length > 0, onclick: async () => { await api("refresh", { parts: ["updates"] }); d.scanning = ["updates"]; render(); } }, d.scanning.includes("updates") ? "Checking…" : "Check for updates"));
  if (!m.methods) return [top, h("div.sheet", {}, h("p.empty", {}, d.scanning.length ? "Looking…" : "Not scanned yet. Press Rescan."))];
  const newest = place => { const found = place && placeOf(place); if (!found) return ["", null]; const u = found.p.update; return [u ? h("span", {}, `${u.latest} is out`) : !d.times.updates ? "Not checked" : d.missed.length ? "Nothing newer found" : "Up to date", u && !u.blocked && h("button.btn.small", { onclick: () => confirmPlan({ action: "update", ids: [place] }, "Update") }, "Update…")]; };
  const count = x => { const n = x.id === "npx" ? m.npx.length : x.id === "pip" ? m.pip.reduce((s, p) => s + p.packages.length, 0) : x.id === "mas" || x.id === "cask" ? d.items.filter(i => i.manager === x.id).length : x.count, to = COUNTS[x.id]; return to && n ? h("a", { href: "#/" + to }, n) : n; };
  const old = m.npx.filter(x => !x.lock), chosen = old.filter(x => side.has(x.id));
  return [top, h("p.hint", {}, d.times.updates ? `Newest versions checked ${ago(d.times.updates)}.` : "Newest versions have not been checked yet."),
    h("section.section", {}, h("h2", {}, "Installers"), h("div.sheet.wordy", {}, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Name"), h("th", {}, "Version"), h("th", {}, "Newest"), h("th", {}, "It came from"), h("th.num", {}, "Installed with it"), h("th", {}, ""))),
      h("tbody", {}, m.methods.map(x => { const [text, button] = x.note && !x.place ? ["", null] : ["npx", "cask", "pip"].includes(x.id) ? ["", null] : newest(x.place); return h("tr", {}, h("td.name", {}, h("b", {}, x.name), h("p", {}, x.about), x.note && h("p.sub", {}, x.note)), h("td.meta", {}, x.version || ""), h("td.meta", {}, text), h("td.meta", {}, x.by), h("td.num", {}, count(x)), h("td", {}, button)); }))))),
    h("section.section", {}, h("h2", {}, "Languages"), h("p.hint", {}, "Tools need these to run. Having more than one version is normal, because different tools ask for different ones. “In use” is the one a new Terminal window picks."),
      h("div.sheet.wordy", {}, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Name"), h("th", {}, "Version"), h("th", {}, "Newest"), h("th", {}, "It came from"), h("th", {}, ""))),
        h("tbody", {}, m.languages.flatMap(l => l.copies.map((c, n) => { const [text, button] = c.note ? ["", null] : newest(c.place); return h("tr", {}, h("td.name", {}, h("b", {}, l.name), " ", c.active && h("span.tag.good", {}, "In use"), n === 0 && h("p", {}, l.about + "."), h("p.path", {}, c.path), c.needed_by.length > 0 && h("p", {}, `Needed by ${c.needed_by.slice(0, 4).join(", ")}${c.needed_by.length > 4 ? ` and ${c.needed_by.length - 4} more` : ""}.`), c.note && h("p.sub", {}, c.note)), h("td.meta", {}, c.version), h("td.meta", {}, text), h("td.meta", {}, c.by), h("td", {}, button)); })))))),
    m.npx.length > 0 && h("section.section", {}, h("h2", {}, "Kept by npx"), h("p.hint", {}, `npx keeps a copy of each tool it runs, ${bytes(m.npx.reduce((s, x) => s + x.size, 0))} in all. Clearing one is safe: it is downloaded again the next time something needs it, in its newest version.`),
      h("div.filters", {}, h("label.check", {}, h("input", { type: "checkbox", id: "allnpx", checked: old.length > 0 && chosen.length === old.length, onchange: e => { for (const x of old) e.target.checked ? side.add(x.id) : side.delete(x.id); render(); } }), `Tick all ${old.length}`), h("button.btn", { disabled: !chosen.length, onclick: () => confirmPlan({ action: "clear_npx", ids: chosen.map(x => x.id) }, "Clear") }, chosen.length ? `Clear ${chosen.length} (${bytes(chosen.reduce((s, x) => s + x.size, 0))})…` : "Clear…")),
      h("ul.rows", {}, m.npx.map(x => h("li", {}, h("input", { type: "checkbox", id: "n" + x.id, disabled: !!x.lock, checked: side.has(x.id), "aria-label": `Tick ${x.name}`, onchange: e => flip(x.id, e.target.checked) }), h("div.grow", {}, h("b", {}, x.name), h("p", {}, [x.version && `Version ${x.version}`, x.latest && `${x.latest} is out`, `kept ${x.date}`, x.lock].filter(Boolean).join(" · "))), h("span.size", {}, bytes(x.size)))))),
    m.pip.map(place => { const ready = place.packages.filter(r => r.latest && !r.lock && place.python), mine = place.packages.filter(r => !r.lock), key = r => place.id + ":" + r.name, picked = ready.filter(r => side.has(key(r)));
      return h("section.section", {}, h("h2", {}, place.name), h("p.hint", {}, LINUX ? (mine.length ? "Added with pip. They all share this Python, so updating one can break a script that expects the old version. Update them only if you need to." : "These were installed for every account, so changing them needs your password.") : mine.length ? `${plural(mine.length, "package")} here ${mine.length === 1 ? "was" : "were"} added with pip, and ${place.packages.length - mine.length} belong to Homebrew. They all share this Python, so updating one can break a script that expects the old version. Update them only if you need to.` : "All of these belong to Homebrew, which updates them with its own tools."),
        ready.length > 0 && h("div.filters", {}, h("button.btn", { disabled: !picked.length, onclick: () => confirmPlan({ action: "update_pip", place: place.id, names: picked.map(r => r.name) }, "Update") }, picked.length ? `Update ${picked.length}…` : "Tick what to update")),
        h("details", { open: ready.length > 0 }, h("summary", {}, plural(place.packages.length, "package")), h("ul.rows.tight", {}, place.packages.map(r => h("li", {}, h("input", { type: "checkbox", id: "y" + key(r), disabled: !ready.includes(r), checked: side.has(key(r)), "aria-label": `Tick ${r.name}`, onchange: e => flip(key(r), e.target.checked) }), h("div.grow", {}, h("b", {}, r.name), " ", r.version || "", r.latest && ` → ${r.latest}`), h("span.size", {}, r.by)))))); })];
}
const launch = (item, p, store) => api("open", { id: p.id, store: !!store && item.manager === "mas" || (!!store && !!item.store_id) }).catch(e => toast(e.message));

// ------------------------------------------------------------------ restore points
async function loadPoints() {
  const wanted = state.arg, turn = state.pointTurn = {}, still = () => state.route === "points" && state.arg === wanted && state.pointTurn === turn;          // also when the same one was opened twice
  try {
    const list = await api("points"), point = wanted && await api("points/compare?id=" + encodeURIComponent(wanted));
    state.points = list;
    if (!still()) return;                                      // another one was opened in the meantime
    if (point) { state.point = point; state.pointTicks = firstTicks(point, state.data.machine); }
    render();
  } catch (error) { if (!still()) return; toast(error.message); if (wanted) location.hash = "#/points"; }
}
const isMac = m => String(m?.os).startsWith("macOS");
// From another computer only what is missing is ticked, and settings files not when they were made for another system.
const firstTicks = (p, to) => new Set(p.rows.filter(r => !r.lock && (p.here ? ["missing", "changed"].includes(r.state) : r.state === "missing" && !((r.type === "settings" || ["brew", "cask"].includes(r.manager)) && isMac(p.machine) !== isMac(to)))).map(r => r.key));
const TYPES = { skill: "skill", agent: "agent", command: "command", rule: "rule", mcp: "server", plugin: "plugin", extension: "extension", tool: "tool", settings: "settings file" };
function pointsPage() {
  if (state.arg) return pointPage();
  const list = state.points;
  return [head("Restore points", "A copy of your whole AI and developer setup at one moment: skills, servers, plugins, tools and settings. Go back to it after a bad change, or use it to set up a new " + PC + ".",
      h("button.btn", { onclick: openPoint }, "Open a file…"), h("button.btn.primary", { onclick: savePoint }, "Save one now…")),
    h("p.hint", {}, "Keys and tokens are never in a restore point. They go into your " + PC + "’s " + KEYSTORE + ", and the panel puts them back when you restore."),
    !list ? h("p.empty", {}, "Loading…") : list.length ? h("ul.rows", {}, list.map(p => h("li", {}, h("div.grow", {}, h("b", {}, p.name), " ", p.bad ? h("span.tag.bad", {}, "Can’t be opened") : !p.here && h("span.tag", {}, `From ${p.machine.name}`), h("p", {}, p.bad ? `${new Date(p.time).toLocaleString()} · ${p.bad}. It still takes up space, so delete it if you don’t need it.` : `${new Date(p.time).toLocaleString()} · ${Object.entries(p.count).map(([k, n]) => plural(n, TYPES[k])).join(", ")}`),
      p.missed.length > 0 && h("p", {}, `Not in it: ${p.missed.join(", ")}`), p.lost.length > 0 && h("p", {}, `Your ${KEYSTORE} did not take these keys: ${p.lost.join(", ")}`)),
      !p.bad && h("a.btn.small", { href: "#/points/" + p.id }, "Compare and restore"), !p.bad && h("button.btn.small", { onclick: async () => { try { const { file } = await api("points/export", { id: p.id }); toast(`Saved as ${file}`); } catch (error) { toast(error.message); } } }, "Save as a file"),
      h("button.btn.small", { onclick: () => openDialog(`Delete “${p.name}”?`, "The restore point goes for good. Your setup stays as it is.", [], [cancel(), h("button.btn.danger", { type: "submit" }, "Delete")], async () => { await api("points/delete", { id: p.id }); closeDialog(); await loadPoints(); }) }, "Delete…"))))
      : h("div.sheet", {}, h("p.empty", {}, "None yet. Save one before you make bigger changes."))];
}
function savePoint() {
  const name = h("input", { type: "text", maxLength: 80, placeholder: new Date().toLocaleDateString(undefined, { month: "long", day: "numeric", year: "numeric" }) });
  openDialog("Save a restore point", "This only reads your setup. It takes a few seconds.", [field("Name", name, "Leave it empty to use today’s date.")], [cancel(), h("button.btn.primary", { type: "submit" }, "Save")], async () => { const done = await api("points/save", { name: name.value }); closeDialog(); await loadPoints(); toast(`Saved ${plural(done.count, "item")}${done.keys ? `, with ${plural(done.keys - done.lost.length, "key")} in your ${KEYSTORE}` : ""}${done.lost.length ? `. Your ${KEYSTORE} did not take ${plural(done.lost.length, "key")}` : ""}${done.missed.length ? `. ${plural(done.missed.length, "thing")} could not be saved: see the list` : ""}`); });
  name.focus();
}
function openPoint() {
  const path = h("input", { type: "text", required: true, placeholder: LINUX ? "~/Downloads/My setup.macsetup" : "~/Downloads/My Mac.macsetup" });
  openDialog("Open a saved setup", "For a file saved with “Save as a file”, here or on another " + PC + ". Opening it changes nothing.", [field("Where the file is", path)], [cancel(), h("button.btn.primary", { type: "submit" }, "Open")], async () => { const { id } = await api("points/open", { path: path.value }); closeDialog(); location.hash = "#/points/" + id; });
  path.focus();
}
function pointPage() {
  const p = state.point, ticks = state.pointTicks, back = h("a.btn", { href: "#/points" }, "All restore points");
  if (!p) return [head("Restore point", null, back), h("p.empty", {}, `Comparing it with your ${PC}…`)];
  const chosen = p.rows.filter(r => ticks.has(r.key)), needed = Object.entries(Object.assign({}, ...chosen.map(r => r.keys))), typed = state.typedKeys ??= {};
  const part = differenceList(p, ticks);
  const from = p.here ? null : p.machine.name;
  return [head(p.name, from ? `The setup of ${from}, ${new Date(p.time).toLocaleString()}. Tick what you want on this ${PC} too.` : `${new Date(p.time).toLocaleString()}. Tick what should go back to how it was.`, back, h("button.btn.primary", { disabled: !chosen.length, onclick: () => confirmPlan({ action: "restore", point: p.id, rows: chosen.map(r => r.key), keys: typedFor(needed, typed) }, from ? "Copy" : "Restore") }, chosen.length ? `Review ${plural(chosen.length, "change")}…` : "Tick something")),
    p.missed?.length > 0 && h("p.note", {}, `These could not be saved in it, so they are not compared: ${p.missed.join(", ")}.`),
    !p.rows.length && h("div.sheet", {}, h("p.empty", {}, from ? `This ${PC} already has everything in it.` : p.missed?.length ? "Everything that is in it is the same now." : `Your ${PC} is exactly as it was then.`)), keysToType(needed, typed, `This ${PC}`),
    part("missing", from ? `Not on this ${PC}` : "Missing now", from ? `${from} has these. Settings files are only ticked when both computers have the same system, because they can name folders that only exist there.` : "These were here then and are gone."), part("changed", from ? "Different here" : "Changed since", from ? `Both have these, but not the same. Tick one to replace yours with the one from ${from}.` : "These are here, but not the same as then."),
    part("version", "Other versions", from ? "Tools that have another version there. Newer is usually better, so these are not ticked." : "Tools that had another version then. Newer is usually better, so these are not ticked."),
    part("added", from ? `Only on this ${PC}` : "Added since", from ? `${from} does not have these. Leave them, unless you want to remove them here.` : "These were not here then. Tick one to remove it, or leave it.")];
}
const typedFor = (needed, typed) => Object.fromEntries(needed.filter(([id]) => typed[id]).map(([id]) => [id, typed[id]]));          // not what was typed for something that is not ticked any more
const keysToType = (needed, typed, where) => needed.length > 0 && h("section.section", {}, h("h2", {}, "Keys to type in"), h("p.hint", {}, where + " does not have these keys. They go into its password store and into the settings files that need them, and are never shown."), needed.map(([id, k]) => field(k.name, h("input", { type: "password", id: "k" + id, autocomplete: "off", value: typed[id] || "", oninput: e => { typed[id] = e.target.value; } }), k.where?.length ? `For ${k.where.slice(0, 3).join(", ")}` : null)));
function differenceList(p, ticks) {
  return (state_, title, about) => { const rows = p.rows.filter(r => r.state === state_), free = rows.filter(r => !r.lock); return rows.length > 0 && h("section.section", {}, h("h2", {}, `${title} (${rows.length})`), h("p.hint", {}, about),
    free.length > 1 && h("div.filters", {}, h("label.check", {}, h("input", { type: "checkbox", id: "all" + state_, checked: free.every(r => ticks.has(r.key)), onchange: e => { for (const r of free) e.target.checked ? ticks.add(r.key) : ticks.delete(r.key); render(); } }), `Tick all ${free.length}`)),
    ...[free, rows.filter(r => r.lock)].map((some, locked) => { const list = some.length > 0 && h("ul.rows", {}, some.map(r => h("li", {}, h("input", { type: "checkbox", id: "r" + r.key, disabled: !!r.lock, checked: ticks.has(r.key), "aria-label": `Tick ${r.name}`, onchange: e => { e.target.checked ? ticks.add(r.key) : ticks.delete(r.key); render(); } }),
      h("div.grow", {}, h("b", {}, r.name), " ", h("span.tag", {}, TYPES[r.type]), r.note && h("p", {}, r.note + "."), r.lock && h("p", {}, r.lock + "."), h("span.path", {}, r.path || [r.app && appOf(r.app).name, MANAGER[r.manager], r.version].filter(Boolean).join(" "), r.project && ` for the project ${r.project}`))))); return locked && some.length > 5 && list ? h("details", {}, h("summary", {}, p.here === true ? `${some.length} that can’t be changed here` : `${some.length} that can’t be copied`), list) : list; })); };
}

// ------------------------------------------------------------------ the other computer
const WAITS = LINUX ? "your Mac" : "your Ubuntu computer";
async function lookThere() { const peer = state.other?.paired?.id; let seen; try { seen = await api("other/look", {}); } catch (error) { seen = { error: error.message }; } if (peer !== state.other?.paired?.id) return; state.there = { ...seen, peer }; if (state.route === "other") render(); }
async function loadOther() {
  try {
    let first = true;
    do {
      const before = JSON.stringify(state.other); state.other = await api("other");
      if (state.other.paired && (!state.there || first)) { state.there ??= {}; lookThere(); }          // again on every visit: something can have changed there
      first = false;
      if (state.sent && state.other.paired && !state.there?.there?.mayChange) lookThere();          // it can be switched on there while this waits
      if (state.route === "other" && JSON.stringify(state.other) !== before) render();
      await new Promise(r => setTimeout(r, state.other.offer ? 1200 : 5000));
    } while (state.route === "other" && !state.stale);
  } catch (error) { toast(error.message); }
}
const withPeer = body => ({ peer: state.other?.paired?.id, ...body });          // which computer the page was talking about. Another window can have connected a different one since
const doOther = async (what, body = {}) => { state.other = await api("other/" + what, withPeer(body)); render(); };
const mayBox = () => h("input", { type: "checkbox" });
const keysText = name => `${name} may also copy the keys and tokens of this ${PC}. Without this, a copy it makes has none in it.`;
const mayText = name => `${name} may also change this ${PC}. You always see the steps first, on the computer you are using.`;
function joinOther() {
  const code = h("input", { type: "text", required: true, placeholder: "ABCD-EFGH-IJKL-MNOP", maxLength: 24 }), box = mayBox(), keys = mayBox();
  openDialog("Type the code", `Open the panel on ${WAITS}, choose “Other computer” there, and press “Show a code”.`, [field("Code", code), h("label.check", {}, box, mayText("The other computer")), h("label.check", {}, keys, keysText("The other computer"))], [cancel(), h("button.btn.primary", { type: "submit" }, "Connect")], async () => {
    dialog.querySelector(".top p").textContent = "Now allow it on the other computer. This one waits.";
    const attempt = crypto.getRandomValues(new Uint32Array(2)).join("-"), stop = () => api("other/cancel", { attempt }).catch(e => toast(e.message));          // Cancel, or Escape, ends the waiting too
    dialog.addEventListener("close", stop, { once: true });
    try { await doOther("join", { code: code.value, change: box.checked, keys: keys.checked, attempt }); } finally { dialog.removeEventListener("close", stop); }
    if (code.isConnected) closeDialog();
    state.there = null; toast(`Connected to ${state.other.paired.name}`); });
  code.focus();
}
function copySetup(here) {                                       // here: from the other computer to this one
  const name = state.other.paired.name, peer = state.other.paired.id, shut = here && !state.there?.there?.mayKeys, box = h("input", { type: "checkbox", disabled: shut });
  openDialog(here ? `Copy from ${name}` : `Copy to ${name}`, here ? `Fetches the setup of ${name} and shows what this ${PC} does not have. Nothing changes until you tick it and confirm the steps.` : `Sends the setup of this ${PC} and shows what ${name} does not have. Nothing changes there until you tick it and confirm the steps.`,
    [h("label.check", {}, box, "Bring the keys and tokens along too. They travel encrypted and go straight into the password store. Without this you type the ones you need."), shut && h("p.note.plain", {}, `${name} does not hand out its keys. You can switch that on there, on its “Other computer” page.`)], [cancel(), h("button.btn.primary", { type: "submit" }, here ? "Fetch it" : "Send it")], async () => {
      dialog.querySelector(".top p").textContent = "This can take a minute.";
      if (here) { const { id } = await api("other/fetch", { keys: box.checked, peer }); closeDialog(); location.hash = "#/points/" + id; return; }
      state.sent = { ...await api("other/send", { keys: box.checked, peer }), peer }; state.sentTicks = firstTicks({ ...state.sent, here: false }, state.there?.there?.machine || { os: state.other.paired.os }); state.typedKeys = null; closeDialog(); render(); });
}
function otherPage() {
  const o = state.other;
  if (!o) return [head("Other computer"), h("p.empty", {}, "Loading…")];
  if (!o.paired) return connectPage(o);
  if (state.there && state.there.peer && state.there.peer !== o.paired.id) state.there = {};          // another computer took the place of the one this was about
  if (state.sent && state.sent.peer !== o.paired.id) state.sent = state.typedKeys = null;          // also what was typed for it
  const { id: peer, name, os, mayChange, mayKeys, since } = o.paired, t = state.there?.there, mine = state.there?.mine;
  if (state.sent) return sentPage(name);
  const actions = [h("button.btn", { disabled: !t, onclick: () => copySetup(false) }, `Copy to ${name}…`), h("button.btn.primary", { disabled: !t, onclick: () => copySetup(true) }, `Copy from ${name}…`)];
  const top = [head(name, `${os}. Connected since ${new Date(since * 1000).toLocaleDateString()}.`, actions)];
  if (!t) top.push(h("p.note", {}, state.there?.error || (o.online ? "Looking…" : o.problem || `${name} is not there right now. Open the panel on it.`), " ", h("button.btn.small", { type: "button", onclick: () => { state.there = {}; render(); lookThere(); } }, "Try again")));
  const say = t && [h("section.section", {}, h("h2", {}, t.glance.title), h("ul.rows", {}, t.glance.lines.length ? t.glance.lines.map(l => h("li", {}, h("div.grow", {}, h("b", {}, l.text)))) : h("li", {}, h("div.grow", {}, h("p", {}, `Nothing on ${name} needs you.`))), t.version !== RELEASE && h("li", {}, h("div.grow", {}, h("b", {}, `Its panel is version ${t.version}, this one is ${RELEASE}`), h("p", {}, "Update the older one from its own Updates page.")))))];
  return [top, say, t && sideBySide(t.items, mine, name),
    h("section.section", {}, h("h2", {}, "This connection"), h("ul.rows", {},
      h("li", {}, h("div.grow", {}, h("b", {}, mayChange ? `${name} may change this ${PC}` : `${name} can look at this ${PC}, but not change it`), h("p", {}, "A setup it sends is kept with your restore points either way. You see the steps before anything changes.")), h("button.btn.small", { onclick: () => doOther("permit", { peer, change: !mayChange }).catch(e => toast(e.message)) }, mayChange ? "Only let it look" : "Let it change things…")),
      h("li", {}, h("div.grow", {}, h("b", {}, mayKeys ? `${name} may copy the keys of this ${PC}` : `${name} can’t copy the keys of this ${PC}`), h("p", {}, "This is about copies that are started on the other computer. Each time keys go there, Activity says so. When you copy something there yourself, you choose each time.")), h("button.btn.small", { onclick: () => doOther("permit", { peer, keys: !mayKeys }).catch(e => toast(e.message)) }, mayKeys ? "Keep my keys here" : "Let it copy keys…")),
      h("li", {}, h("div.grow", {}, h("b", {}, "Disconnect"), h("p", {}, "Nothing on either computer changes. To connect again you need a new code.")), h("button.btn.small", { onclick: () => openDialog(`Disconnect ${name}?`, "Press Disconnect on the other computer too.", [], [cancel(), h("button.btn.danger", { type: "submit" }, "Disconnect")], async () => { await doOther("forget", { peer }); state.there = state.sent = null; closeDialog(); render(); }) }, "Disconnect…"))))];
}
function connectPage(o) {
  const offer = o.offer;
  if (offer?.asked?.request !== state.asking) Object.assign(state, { asking: offer?.asked?.request, may: false, mayKeys: false });          // every request starts without ticks
  const about = `See ${WAITS} in this panel too, compare the two and copy a setup across.`;
  if (offer?.asked) return [head("Other computer", about), h("section.section", {}, h("h2", {}, `${offer.asked.name} wants to connect`), h("p.hint", {}, `${offer.asked.os}. It knows the code. Only allow it if you typed the code there just now.`),
    h("label.check", {}, h("input", { type: "checkbox", id: "maychange", checked: !!state.may, onchange: e => { state.may = e.target.checked; } }), mayText(offer.asked.name)), h("label.check", {}, h("input", { type: "checkbox", id: "maykeys", checked: !!state.mayKeys, onchange: e => { state.mayKeys = e.target.checked; } }), keysText(offer.asked.name)), h("div.filters.after", {}, h("button.btn.primary", { onclick: () => { state.there = null; doOther("allow", { yes: true, request: offer.asked.request, change: !!state.may, keys: !!state.mayKeys }).catch(e => toast(e.message)); } }, "Allow"), h("button.btn", { onclick: () => doOther("allow", { yes: false, request: offer.asked.request }).catch(e => toast(e.message)) }, "Refuse")))];
  if (offer) return [head("Other computer", about, h("button.btn", { onclick: () => doOther("cancel").catch(e => toast(e.message)) }, offer.ended ? "Close" : "Cancel")), offer.ended ? h("p.note", {}, offer.ended + ". ", h("button.btn.small", { type: "button", onclick: () => doOther("wait").catch(e => toast(e.message)) }, "Show a new code")) :
    h("section.section", {}, h("h2", {}, "Type this code on the other computer"), h("p.hint", {}, `There, open the panel, choose “Other computer” and press “Type a code”. The code works once, until ${new Date(offer.until * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}.`),
      offer.codes.map((c, n) => h("div", {}, offer.codes.length > 1 && h("p.hint", {}, c.tailscale ? "Through Tailscale" : n === 0 ? "On the same network" : `If that one does not work (${c.address})`), h("p.code", {}, c.code))))];
  return [head("Other computer", about), h("section.section", {}, h("ul.rows", {},
      h("li", {}, h("div.grow", {}, h("b", {}, `1. On ${LINUX ? "this computer" : "your Ubuntu computer"}: show a code`), h("p", {}, LINUX ? "Then type it on your Mac." : "Open the panel there, choose “Other computer” and press “Show a code”.")), LINUX ? h("button.btn.primary", { onclick: () => doOther("wait").catch(e => toast(e.message)) }, "Show a code") : null),
      h("li", {}, h("div.grow", {}, h("b", {}, `2. On ${LINUX ? "your Mac" : "this Mac"}: type the code`), h("p", {}, LINUX ? "Open the panel there, choose “Other computer” and press “Type a code”." : "Then allow it on the Ubuntu computer.")), LINUX ? null : h("button.btn.primary", { onclick: joinOther }, "Type a code…")))),
    h("p.hint", {}, "Both have to be on the same network, or both use Tailscale. They talk to each other directly and encrypted, and to nobody else. ", h("button.btn.small", { type: "button", onclick: () => LINUX ? joinOther() : doOther("wait").catch(e => toast(e.message)) }, "Do it the other way round"))];
}
function sentPage(name) {
  const p = state.sent, ticks = state.sentTicks, chosen = p.rows.filter(r => ticks.has(r.key)), typed = state.typedKeys ??= {}, needed = Object.entries(Object.assign({}, ...chosen.map(r => r.keys))), part = differenceList(p, ticks), allowed = state.there?.there?.mayChange;
  return [head(`Copy to ${name}`, `What this ${PC} has and ${name} does not have the same way. Tick what should go there.`, h("button.btn", { onclick: () => { state.sent = state.typedKeys = null; render(); } }, "Back"),
      h("button.btn.primary", { disabled: !chosen.length || !allowed, onclick: () => confirmPlan({ peer: p.peer, point: p.point, rows: chosen.map(r => r.key), keys: typedFor(needed, typed) }, "Copy", name) }, chosen.length ? `Review ${plural(chosen.length, "change")}…` : "Tick something")),
    !allowed && h("p.note", {}, `${name} does not let this ${PC} change it. Switch that on there, on its “Other computer” page. Or finish there: this setup is now in its Restore points.`),
    p.missed?.length > 0 && h("p.note", {}, `These could not be sent, so they are not compared: ${p.missed.join(", ")}.`), !p.rows.some(r => r.state !== "added") && h("div.sheet", {}, h("p.empty", {}, `${name} already has everything.`)), keysToType(needed, typed, name),
    part("missing", `Not on ${name}`, `This ${PC} has these. Settings files are not ticked, because they can name folders that only exist here.`), part("changed", "Different there", `Both have these, but not the same. Tick one to replace the one on ${name}.`), part("version", "Other versions", "Tools that have another version there. Newer is usually better, so these are not ticked."), part("added", `Only on ${name}`, `This ${PC} does not have these. Leave them, unless you want to remove them there.`)];
}
function sideBySide(there, mine, name) {
  const id = i => [i.kind, i.manager && !["macapp"].includes(i.kind) ? i.manager : "", i.name.toLowerCase()].join(":"), a = new Map(there.map(i => [id(i), i])), b = new Map(mine.map(i => [id(i), i])), words = state.sideText || "";
  const same = (x, y) => (x.hash.length && y.hash.length ? x.hash.length === y.hash.length && x.hash.every(v => y.hash.includes(v)) : (x.version || null) === (y.version || null));
  const all = [...new Set([...a.keys(), ...b.keys()])].map(k => ({ k, x: a.get(k), y: b.get(k) })).map(r => ({ ...r, i: r.x || r.y, state: !r.y ? "there" : !r.x ? "here" : same(r.x, r.y) ? "same" : "differs" }));
  const order = ["skill", "mcp", "plugin", "agent", "command", "rule", "hook", "extension"], place = r => { const n = order.indexOf(r.i.kind); return n < 0 ? r.i.kind === "macapp" ? 99 : 50 : n; };
  const tabs = [["there", `Only on ${name}`], ["here", `Only on this ${PC}`], ["differs", "Different"], ["same", "The same"]], at = state.sideTab || "there", rows = all.filter(r => r.state === at && (!words || `${r.i.name} ${r.i.desc}`.toLowerCase().includes(words.toLowerCase()))).sort((p, q) => place(p) - place(q) || p.i.name.localeCompare(q.i.name));
  return h("section.section", {}, h("h2", {}, "Side by side"), h("div.steps-nav", { role: "group", "aria-label": "Compare" }, tabs.map(([t, title]) => h("button", { type: "button", "aria-pressed": String(t === at), onclick: () => { state.sideTab = t; render(); } }, h("b", {}, title), h("small", {}, plural(all.filter(r => r.state === t).length, "item"))))),
    h("div.filters", {}, h("input", { type: "search", id: "sidetext", placeholder: "Search in this list", "aria-label": "Search in this list", value: words, oninput: e => { state.sideText = e.target.value; render(); } })),
    h("div.sheet", {}, rows.length ? h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Name"), h("th", {}, "Kind"), at !== "here" && h("th", {}, name), at !== "there" && h("th", {}, `This ${PC}`))), h("tbody", {}, rows.slice(0, 300).map(r => h("tr", {}, h("td.name", {}, h("b", {}, r.i.name), r.i.desc && h("p", {}, r.i.desc)), h("td", {}, r.i.kind === "macapp" ? "App" : KIND[r.i.kind] || "", r.i.manager && h("div.sub", {}, MANAGER[r.i.manager] || r.i.manager)), at !== "here" && h("td", {}, r.x.version || (at === "differs" ? "another copy" : "yes")), at !== "there" && h("td", {}, r.y.version || (at === "differs" ? "another copy" : "yes")))))) : h("p.empty", {}, "Nothing in this list.")),
    at === "same" && rows.some(r => r.i.kind === "mcp") && h("p.hint", {}, "Servers are under “The same” when their command, address, folder and the names of their settings match. Keys and other values are not compared."),
    rows.length > 300 && h("p.hint", {}, `And ${rows.length - 300} more. Search to find one.`));
}

// ------------------------------------------------------------------ weekly check-up
const DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
function checkupPage() {
  const c = state.data.checkup, on = c.schedule, last = c.last, words = { server: ["Servers that do not work", "bad"], file: ["Settings files with a mistake", "bad"], key: ["Exposed keys", "warn"], update: ["Updates", ""] };
  const day = h("select", { "aria-label": "Day" }, DAYS.map((d, n) => h("option", { value: n, selected: n === (on?.day ?? 1) }, d))), hour = h("select", { "aria-label": "Time" }, [...Array(24).keys()].map(n => h("option", { value: n, selected: n === (on?.hour ?? 9) }, `${n % 12 || 12} ${n < 12 ? "AM" : "PM"}`)));
  return [head("Weekly check-up", "Once a week the panel scans your " + PC + " by itself and shows a notification if it finds updates, exposed keys or servers that don’t work. It never changes anything.",
      h("button.btn", { disabled: c.running, onclick: async () => { try { await api("checkup/run", {}); c.running = true; render(); } catch (error) { toast(error.message); } } }, c.running ? "Checking… this takes a minute or two" : "Check now")),
    h("section.section", {}, h("ul.rows", {}, h("li", {}, h("div.grow", {}, h("b", {}, on ? `On: every ${DAYS[on.day]} at ${on.hour % 12 || 12} ${on.hour < 12 ? "AM" : "PM"}` : "Off"), h("p", {}, LINUX ? "If your computer is off at that time, it checks the next time you sign in. The panel does not have to be open." : "If your Mac is asleep at that time, it checks when it wakes up. The panel does not have to be open.")),
      h("div.inline", {}, day, hour), h("button.btn.small", { onclick: () => confirmPlan({ action: "checkup", on: true, day: +day.value, hour: +hour.value }, on ? "Change it" : "Turn on") }, on ? "Change…" : "Turn on…"), on && h("button.btn.small", { onclick: () => confirmPlan({ action: "checkup", on: false }, "Turn off") }, "Turn off…")),
      h("li", {}, h("div.grow", {}, h("b", {}, "Notifications"), h("p", {}, `Try one to see that ${LINUX ? "Ubuntu" : "macOS"} lets the panel show them.`)), h("button.btn.small", { onclick: async () => { try { const { result } = await api("checkup/try", {}); toast(result === "sent" ? LINUX ? "Sent. Look at the top of your screen" : "Sent. Look at the top right of your screen" : LINUX ? "It did not work. Open Settings, Notifications, and check that Do Not Disturb is off" : "macOS does not allow it. Open System Settings, Notifications, Mac Control Panel, and switch them on"); } catch (error) { toast(error.message); } } }, "Send a test")))),
    last ? h("section.section", {}, h("h2", {}, `Last check-up, ${new Date(last.time).toLocaleString()}`), last.missed?.length > 0 && h("p.hint", {}, `Could not check: ${last.missed.join(", ")}.`),
      last.found.length ? Object.entries(words).map(([what, [title, tone]]) => { const rows = last.found.filter(f => f.what === what); return rows.length > 0 && h("div.section", {}, h("h3", {}, `${title} (${rows.length})`), h("ul.rows", {}, rows.map(f => h("li", {}, h("div.grow", {}, h("b", {}, f.name), " ", f.new && h("span.tag" + (tone ? "." + tone : ""), {}, "New"), h("p", {}, f.detail)), f.what === "server" && state.data.byId.has(f.item) && isBroken(brokenPlace(state.data.byId.get(f.item))) && h("button.btn.small.primary", { onclick: () => fixIt({ id: brokenPlace(state.data.byId.get(f.item)).id }, f.name) }, "Fix it…"), state.data.byId.has(f.item) && h("button.btn.small", { onclick: () => openItem(f.item) }, "Open")))), what === "update" && h("p", {}, h("a", { href: "#/updates" }, "Go to Updates"))); }) : h("div.sheet", {}, h("p.empty", {}, last.missed?.length ? "Nothing found in what could be checked." : "Nothing found. All good."))) : h("div.sheet", {}, h("p.empty", {}, "No check-up yet."))];
}

// testing servers
async function runTest(p, sure = false) { try { return await api("test", { id: p.id, sure, runs: sure ? p.runs ?? "" : null, stamp: sure ? p.stamp : null }); } catch (error) { return { state: "failed", note: error.message }; } }
function testOne(item, p, button) {
  const go = async sure => { button.disabled = true; button.textContent = "Testing…"; const result = await runTest(p, sure); await load().catch(() => {}); render(); toast(`${item.name}: ${result.note}`); };
  if (!p.project) return go(p.enabled === false);
  openDialog(`Test ${item.name}?`, p.mcp.transport === "stdio" ? "This starts the project’s server on your " + PC + ", the way your apps would. Only do it if you trust this project." : "This calls the address the project gives. If its settings ask for variables of your " + PC + ", which can be keys, those are sent along. Only do it if you trust this project.", [h("pre", {}, p.runs)], [cancel(), h("button.btn.primary", { type: "submit" }, "Test it")], async () => { closeDialog(); await go(true); });
}
async function testAll() {
  const queue = state.data.items.filter(i => i.kind === "mcp").flatMap(i => i.placements).filter(p => p.scope === "user" && testable(p)), jobs = [...queue], said = [];
  state.checking = true; render();
  const work = async () => { while (jobs.length) { said.push((await runTest(jobs.shift())).state); await load().catch(() => {}); render(); } };
  await Promise.all([work(), work(), work()]);
  state.checking = false; render();
  const count = s => said.filter(x => x === s).length;          // what this round said, not what an earlier one did
  toast(`${count("ok")} work, ${count("sign-in")} need a sign-in, ${count("failed")} do not work${count("unknown") ? `, ${count("unknown")} can’t be tested here` : ""}`);
}

// ------------------------------------------------------------------ details
function openItem(id) { state.open = id; state.picked = null; $(".drawer")?.remove(); drawer(); }
function closeDrawer() { state.open = null; $(".drawer")?.remove(); document.querySelectorAll("tr[aria-selected=true]").forEach(r => r.setAttribute("aria-selected", "false")); }
const loaders = (p, how) => p.apps.filter(a => a.how === how).map(a => appOf(a.id).name + (appOf(a.id).installed ? "" : " (not installed)"));
function drawer() {
  const item = state.data.byId.get(state.open);
  if (!item) return closeDrawer();
  const all = item.placements, free = all.filter(p => !p.lock && !isOld(p)), picked = state.picked ??= new Set(free.length === 1 ? [free[0].id] : []);
  for (const id of [...picked]) if (!all.some(p => p.id === id)) picked.delete(id);
  const first = all[0], canDeploy = ["skill", "mcp", "extension"].includes(item.kind) && !all.every(p => keptByName(p));
  const remove = h("button.btn", { disabled: !picked.size, onclick: () => confirmPlan({ action: "remove", ids: [...picked] }, item.kind in { brew: 1, node: 1, python: 1, tool: 1, plugin: 1, extension: 1, macapp: 1 } ? "Uninstall" : "Remove") });
  const relabel = () => { remove.disabled = !picked.size; remove.textContent = all.filter(p => !p.lock).length > 1 ? (picked.size ? `Remove from ${plural(picked.size, "place")}…` : "Tick places to remove") : item.manager || ["plugin", "extension"].includes(item.kind) ? "Uninstall…" : "Remove…"; };
  relabel();
  const fact = (label, value) => value ? [h("dt", {}, label), h("dd", {}, value)] : [];
  const place = p => h("li", {},
    h("input", { type: "checkbox", disabled: !!p.lock, checked: picked.has(p.id), "aria-label": `Select ${p.path}`, onchange: e => { e.target.checked ? picked.add(p.id) : picked.delete(p.id); relabel(); } }),
    h("div", {}, h("span.path", {}, p.path), " ", h("span.tags", {}, p.project && h("span.tag", {}, "Project: " + p.folder), p.status === "broken" && h("span.tag.bad", {}, "Broken"), p.status === "off" && h("span.tag", {}, "Off"), item.variants > 1 && p.hash && h("span.tag", { title: "Copies with the same letters are identical" }, "Version " + p.hash.slice(0, 4)))),
    loaders(p, "own").length > 0 && h("p.full", {}, "Used by ", loaders(p, "own").join(", ")), loaders(p, "also").length > 0 && h("p.full", {}, "Also loaded from here by ", loaders(p, "also").join(", ")),
    h("p.full", {}, p.via), p.runs && h("p.full", {}, "Runs: ", h("code", {}, p.runs)), p.mcp?.env?.length > 0 && h("p.full", {}, "Variables: ", h("code", {}, p.mcp.env.join(", ")), " (values hidden)"), p.mcp?.headers?.length > 0 && h("p.full", {}, "Headers: ", h("code", {}, p.mcp.headers.join(", ")), " (values hidden)"),
    p.problem && h("p.full", {}, h("span.tag.bad", {}, p.problem)), isBroken(p) && h("p.full", {}, h("button.btn.small.primary", { type: "button", onclick: () => fixIt({ id: p.id }, item.name) }, "Fix it…")), p.lock && h("p.full", {}, p.lock),
    p.update && h("p.full", {}, h("span.tag", {}, "Update available"), " ", updateText(p), p.update.blocked && ". " + p.update.blocked),
    p.test && h("div.full", {}, h("p", {}, testTag(p.test), " ", p.test.note.replace(/\.?$/, "."), ` Tested ${ago(p.test.at)}.`), p.test.tools?.length > 0 && h("details", {}, h("summary", {}, "Its tools"), h("p", {}, h("code", {}, p.test.tools.join(", "))))),
    riskNotes(p).map(r => h("p.full", {}, r)),
    h("div.links.full", {}, h("button", { type: "button", onclick: () => api("reveal", { id: p.id }).catch(e => toast(e.message)) }, LINUX ? "Show in Files" : "Show in Finder"), item.kind === "macapp" && h("button", { type: "button", onclick: () => launch(item, p) }, "Open the app"), item.store_id && h("button", { type: "button", onclick: () => launch(item, p, true) }, "See it in the App Store"),
      ["skill", "agent", "command", "rule"].includes(item.kind) && p.status !== "broken" && h("button", { type: "button", onclick: () => showText(item, p) }, "Read it"),
      item.owner && appItem(item) && h("button", { type: "button", onclick: () => openItem(appItem(item).id) }, "See the app"),
      (p.update ? !p.update.blocked : item.blind && !p.lock) && h("button", { type: "button", onclick: () => confirmPlan({ action: "update", ids: [p.id] }, "Update") }, "Update"),
      item.kind === "mcp" && testable(p) && h("button", { type: "button", onclick: e => testOne(item, p, e.target) }, "Test"),
      p.toggle && !keptByName(p) && h("button", { type: "button", onclick: () => confirmPlan({ action: "toggle", id: p.id, on: p.enabled === false }, p.enabled === false ? "Turn on" : "Turn off") }, p.enabled === false ? "Turn on" : "Turn off")));
  const current = all.filter(p => !isOld(p)), older = all.filter(isOld);
  $(".drawer")?.remove();
  $("#app").append(h("aside.drawer", { "aria-label": called(item) },
    h("header", {}, h("h2", {}, called(item)), h("button.btn.small", { onclick: closeDrawer, "aria-label": "Close details" }, "Close")),
    h("p.desc", {}, item.desc || "No description."),
    item.variants > 1 && ["skill", "agent", "command", "rule"].includes(item.kind) && h("p.note", {}, `Its copies are not all the same: there are ${item.variants} versions. `, h("button.btn.quiet.small", { type: "button", onclick: () => compareCopies(item) }, "Compare them…")),
    h("div.actions", {}, canDeploy && h("button.btn.primary", { onclick: () => deploy(item) }, "Deploy to…"), item.removable && remove),
    h("dl.facts", {}, fact("Type", KIND[item.kind] + (item.bundle ? `, from the ${item.bundle.name}`.replace("from the Ships", "ships").replace("from the Claude account", "from your Claude account") : "")), fact("Made by", item.kind === "macapp" ? null : item.source), fact("Version", item.version), fact("Installed", item.via), fact("Added", item.added || first.added), fact("Last used", item.used ? `${item.used.last}, ${plural(item.used.count, "time")} in ${item.used.apps.map(a => appOf(a).name).join(" and ")}` : item.tracked ? "No use on record in Claude Code or Codex" : null), fact("Space", costText(item)), fact("Last opened", item.opened), fact("Size", bytes(item.size)),
      fact("Website", safeLink(item.url) && h("a", { href: item.url, target: "_blank", rel: "noreferrer" }, item.url.replace(/^https:\/\//, "").replace(/\/$/, ""))),
      fact("Commands", item.bins?.length > 0 && h("code", {}, item.bins.join(", "))), fact("Used by", item.usedBy?.length > 0 && item.usedBy.map(u => `${u.name} ${KIND[u.kind]} (${u.apps.map(a => appOf(a).name).join(", ")})`).join("; ")),
      fact("Needed by", item.needed_by?.join(", ")), fact("Includes", first.includes && Object.entries(first.includes).map(([k, n]) => plural(n, KIND[k] === "MCP server" ? "MCP server" : KIND[k].toLowerCase())).join(", "))),
    h("h3", {}, plural(current.length, "place"), free.length > 1 && h("button.btn.quiet.small", { type: "button", onclick: () => { const wide = free.filter(p => p.scope === "user"), pool = wide.length ? wide : free, every = pool.every(p => picked.has(p.id)); for (const p of pool) every ? picked.delete(p.id) : picked.add(p.id); drawer(); } }, free.some(p => p.scope === "user") ? "Tick all computer-wide" : "Tick all")), h("ul.places", {}, current.map(place)),
    older.length > 0 && h("details", {}, h("summary", {}, `${plural(older.length, "place")} in older folders`), h("ul.places", {}, older.map(place))),
    item.packages && [h("h3", {}, "Packages"), h("pre", {}, Object.entries(item.packages).map(([n, v]) => `${n} ${v}`).join("\n"))]));
}
async function showText(item, p) {
  try { const at = turn, { text } = await api("text?id=" + p.id); if (at !== turn || busy) return; openDialog(item.name, p.path, [h("pre", {}, text ?? "This file can’t be read here. It may only be in iCloud.")], [h("button.btn", { type: "button", onclick: closeDialog }, "Close")]); } catch (error) { toast(error.message); }
}

// ------------------------------------------------------------------ dialogs
const dialog = $("#dialog");
let busy = false, turn = 0;                                      // `turn` changes with every dialog that opens or closes, so that a late answer does not take the place of a newer one
dialog.addEventListener("cancel", event => { if (busy) event.preventDefault(); });
dialog.addEventListener("close", () => { turn++; });
function closeDialog() { if (!busy) dialog.close(); }
function openDialog(title, about, middle, foot, submit) {
  turn++;
  dialog.replaceChildren(h("form", { onsubmit: async event => { event.preventDefault(); if (submit) { const button = event.submitter; if (button) button.disabled = true; try { await submit(); } catch (error) { if (event.target.isConnected && dialog.open) problem(error.message); else toast(error.message); } finally { if (button) button.disabled = false; } } } },
    h("div.top", {}, h("h2", {}, title), about && h("p", {}, about)), h("div.mid", {}, middle), h("div.foot", {}, foot)));
  if (!dialog.open) dialog.showModal();
}
function problem(text) { dialog.querySelector(".note.bad.live")?.remove(); const note = h("p.note.bad.live", { role: "alert" }, text); dialog.querySelector(".mid").append(note); note.scrollIntoView({ block: "nearest" }); }
const cancel = () => h("button.btn", { type: "button", onclick: closeDialog }, "Cancel");
const field = (label, input, help) => h("label.field", {}, h("span", {}, label), input, help && h("small", {}, help));

async function confirmPlan(request, verb, there) {               // `there`: the name of the other computer, when the steps run on it
  const via = there ? "other/" : "";
  if (busy) return;
  let plan;
  const at = turn;
  if (there) request = withPeer(request);
  try { plan = await api(via + "plan", request); if (at !== turn) return; } catch (error) { if (at !== turn) return; if (dialog.open) return problem(error.message); return toast(error.message); }
  const form = dialog.open && !$("#dialog .note.good") && !$("#dialog .plan") ? [...dialog.childNodes] : null;      // keep a filled-in form to go back to
  const typed = plan.typeName && h("input", { type: "text", autocomplete: "off", required: true });
  const undo = { full: "You can undo this from Activity.", reinstall: "Undo reinstalls it. Its own saved data may not come back.", older: "Undo installs the version you have now again.", some: "Undo only covers part of this. " + (LINUX ? "Packages from apt" : "Homebrew packages") + " and plugins can’t go back to an older version from here.", none: "This can’t be undone from here.", again: "There is nothing to undo here: npx downloads them again when it needs them." }[plan.undo];
  openDialog(there ? `Copy to ${there}` : plan.title, there ? `These steps run on ${there}. It saves a restore point first.` : null, [h("ol.steps.plan", {}, plan.steps.map(s => h("li", {}, s))), plan.commands.length > 0 && h("pre", {}, plan.commands.join("\n")), plan.warnings.map(w => h("p.note", {}, w)), h("p.note.plain", {}, there ? undo.replace("from Activity", `on ${there}, from Activity there`) : undo), plan.option && h("label.check", {}, h("input", { type: "checkbox", checked: plan.option.on, onchange: async e => { const go = dialog.querySelector("button[type=submit]"), box = e.target; go.disabled = box.disabled = true; await confirmPlan({ ...request, [plan.option.key]: box.checked }, verb); if (box.isConnected) { box.checked = plan.option.on; go.disabled = box.disabled = false; } } }), plan.option.label), plan.report?.length > 0 && lookReport(plan.report), plan.skipped?.length > 0 && h("details.skipped", { open: plan.skipped.length < 6 }, h("summary", {}, `Left out: ${plural(plan.skipped.length, "update")}`), h("ul", {}, plan.skipped.map(s => h("li", {}, h("b", {}, s.name), ` ${s.why.replace(/\.$/, "")}.`)))), typed && field(`Type ${plan.typeName} to confirm`, typed)],
    [form ? h("button.btn", { type: "button", onclick: () => dialog.replaceChildren(...form) }, "Back") : cancel(), h(`button.btn.${/Remove|Uninstall/.test(verb) ? "danger" : "primary"}`, { type: "submit" }, verb)], async () => {
      const foot = [...dialog.querySelectorAll(".foot button")];
      busy = true;                                               // from here on it can be going on already, so there is no way back
      for (const b of foot) b.disabled = true;
      let job;
      try { ({ job } = await api(via + "run", { plan: plan.id, typed: typed?.value, ...(there && { peer: request.peer }) })); } catch (error) { busy = false; for (const b of foot) b.disabled = false; throw error; }
      await follow(job, plan, there, request.peer); });
}
async function follow(id, plan, there, peer) {
  busy = true;
  const log = h("pre", {}, "Starting…"), note = h("div");
  openDialog(plan.title, "Working. Keep this page open.", [note, log], [h("button.btn", { type: "button", id: "stop", hidden: true, onclick: e => { e.target.disabled = true; api("jobs/stop", { id }).catch(() => {}); } }, "Stop")]);
  let job;
  try {
    do { await new Promise(r => setTimeout(r, 350)); job = await api(there ? `other/job?id=${encodeURIComponent(id)}&peer=${encodeURIComponent(peer || "")}` : "jobs/" + id); log.textContent = job.log.join("\n") || "Working…"; log.scrollTop = log.scrollHeight; if ($("#stop")) $("#stop").hidden = !job.canStop; if (job.status === "refreshing") dialog.querySelector(".top p").textContent = "Updating the list…"; } while (!["done", "failed"].includes(job.status));
    if (!job.restart) await load();
  } catch (error) { job = { ...job, status: "failed", lost: error.message }; } finally { busy = false; }
  if (job.restart) { closeDialog(); return restartPanel(job.restart); }
  const good = job.status === "done";
  dialog.querySelector(".top p").textContent = "";
  note.replaceChildren(h(`p.note${good ? (job.problems?.length ? "" : ".good") : ".bad"}`, {}, good ? (job.problems?.length ? `Finished, but not everything worked: ${job.problems.join("; ")}.` : "Done.") + (job.result ? ` ${job.result}` : "") + (job.after?.length ? ` To pick it up: ${job.after.map(a => a[0].toLowerCase() + a.slice(1)).join("; ")}.` : "") : job.lost ? `The page lost sight of this change (${job.lost}). It may still be going on, or be finished: look in Activity${there ? ` on ${there}` : ""}.` : there ? `It stopped before finishing. ${job.did === false ? "Nothing was changed." : `Something on ${there} may have changed already. Look in Activity there: what can be undone is undone there.`}` : "It stopped before finishing. " + (job.canUndo ? "The steps that did finish can be undone." : job.did ? "Something may have changed already, and that can’t be undone from here. Look at what it did." : "Nothing was changed.")));
  if (job.told?.text) note[good && !job.problems?.length ? "replaceChildren" : "append"](h("p.note" + (job.told.good ? ".good" : ""), {}, job.told.text));
  dialog.querySelector(".foot").replaceChildren(...[job.canUndo && !there && h("button.btn.left", { type: "button", onclick: () => confirmPlan({ action: "undo", id: job.entry }, "Undo") }, "Undo…"), h("button.btn.primary", { type: "button", onclick: closeDialog }, "Close")].filter(Boolean));
  if (state.route === "activity") state.activity = await api("activity");
  if (state.route === "points") { state.point = null; await loadPoints(); }
  if (state.route === "cleanup") state.clean = null;
  if (state.route === "disk") { state.space = new Set(); await loadDisk(); }
  if (state.route === "care") await loadCare();
  if (there) { state.sent = null; lookThere(); }
  state.typedKeys = null;
  state.side.clear();
  render();
}

// ------------------------------------------------------------------ fix it for me
const isBroken = p => p.status === "broken" || p.test?.state === "failed";
const brokenPlace = item => item.placements.find(p => isBroken(p) && !isOld(p)) || item.placements.find(isBroken) || item.placements[0];
async function fixIt(what, name) {
  openDialog(`What is wrong with ${name}?`, "Looking. A server is started for a moment to see what it says.", [h("p.empty", {}, "This can take up to a minute.")], [cancel()]);
  let found;
  const at = turn;
  try { found = await api("repair/look", what); } catch (error) { if (at === turn) closeDialog(); return toast(error.message); }
  if (at !== turn) return;
  await load().catch(() => {}); render();
  if (!found.fixes.length) return openDialog(`What is wrong with ${name}?`, null, [h("p.why", {}, found.why)], [h("button.btn.primary", { type: "button", onclick: closeDialog }, "Close")]);
  let chosen = found.fixes[0];
  const input = h("input", { type: "password", autocomplete: "off" }), ask = h("div"), show = () => ask.replaceChildren(...(chosen.ask ? [field(chosen.ask.label, input, "It goes straight into the settings file and is never shown.")] : []));
  const list = h("div.pick.fixes", {}, found.fixes.map((f, n) => h("label", {}, h("input", { type: "radio", name: "fix", checked: n === 0, onchange: () => { chosen = f; show(); } }), h("span", {}, f.label, n === 0 && found.fixes.length > 1 && h("span.tag.good", {}, "Try this first")), h("small", {}, f.about))));
  openDialog(`What is wrong with ${name}?`, null, [h("p.why", {}, found.why), h("fieldset", {}, h("legend", {}, found.fixes.length > 1 ? "Ways to fix it" : "What you can do"), list), ask], [cancel(), h("button.btn.primary", { type: "submit" }, "Show the steps")],
    () => confirmPlan({ action: "repair", ...what, fix: chosen.id, value: chosen.ask ? input.value : null }, chosen.id === "remove" ? "Remove" : "Fix it"));
  show();
}

// ------------------------------------------------------------------ choosing where to deploy
const canTake = (app, kind, project) => kind === "extension" ? app.extensions && !project : kind === "skill" ? !!(project ? app.projectSkills : app.skills) : !!(project ? app.projectMcp : app.mcp);
function targetPicker(kind, item, preset, remote) {
  const chosen = new Set(), apps = state.data.apps.filter(a => a.installed);
  const has = (app, project) => item?.placements.find(p => (p.project || null) === (project || null) && p.apps.some(a => a.id === app.id && a.how === "own"));
  const via = app => item?.placements.find(p => !p.project && p.apps.some(a => a.id === app.id && a.how === "also"));
  const row = (app, project) => {
    const id = JSON.stringify({ app: app.id, ...(project && { project }) }), present = has(app, project), other = !project && !present && via(app);
    const wrong = kind === "mcp" && remote?.() && !app.transports.includes(remote());
    if (app.id === preset && !project && !wrong) chosen.add(id);
    return h("label", {}, h("input", { type: "checkbox", checked: chosen.has(id), disabled: !!wrong, onchange: e => e.target.checked ? chosen.add(id) : chosen.delete(id) }), h("span", {}, app.name),
      h("small", {}, wrong ? (app.transports.includes("http") ? "This app can’t use this older kind of remote server (SSE)" : "Remote servers are added on claude.ai for this app") : present ? "Already there. Choosing it replaces that copy if it differs" : other ? `Already loads it from ${other.path}` : project ? (kind === "skill" ? app.projectSkills : app.projectMcp) : kind === "skill" ? app.skills : kind === "mcp" ? app.mcp : ""));
  };
  const wide = h("div.pick"), inProject = h("div.pick", { hidden: true });
  const fill = () => wide.replaceChildren(...apps.filter(a => canTake(a, kind)).map(a => row(a)));
  fill();
  const project = h("select", { onchange: e => { for (const c of [...chosen]) if (JSON.parse(c).project) chosen.delete(c); inProject.hidden = !e.target.value; inProject.replaceChildren(...(e.target.value ? apps.filter(a => canTake(a, kind, true)).map(a => row(a, e.target.value)) : [])); } },
    h("option", { value: "" }, "No project"), state.data.projects.filter(p => !p.archived).map(p => h("option", { value: p.path }, shortPlace(p.path))));
  return { refill: () => { chosen.clear(); preset = null; fill(); project.value = ""; inProject.hidden = true; }, get: () => [...chosen].map(c => JSON.parse(c)),
    node: [h("fieldset", {}, h("legend", {}, kind === "extension" ? "Editors" : `For the whole ${PC}`), wide), kind !== "extension" && h("fieldset", {}, h("legend", {}, "In one project"), project, inProject)] };
}
const modePicker = () => { const mode = h("select", {}, h("option", { value: "link" }, "Link apps to one shared copy (stays in sync)"), h("option", { value: "copy" }, "Give each app its own copy")); return [mode, field("How", mode, "Projects always get their own copy.")]; };

function deploy(item, preset) {
  const usable = item.placements.filter(p => ["ok", "off"].includes(p.status) && !keptByName(p));
  if (!usable.length) return toast(item.placements[0].lock || "This copy can’t be deployed");
  usable.sort((a, b) => !!a.link - !!b.link || (a.scope === "project") - (b.scope === "project"));
  const from = usable.length > 1 && (item.kind === "mcp" || item.variants > 1) ? h("select", {}, usable.map(p => h("option", { value: p.id }, p.path + (p.project ? ` (${p.folder})` : "")))) : null;
  const chosen = () => from ? usable.find(p => p.id === from.value) : usable[0];
  const picker = targetPicker(item.kind, item, preset, () => chosen().mcp && chosen().mcp.transport !== "stdio" && chosen().mcp.transport), [mode, modeField] = modePicker();
  from?.addEventListener("change", picker.refill);             // another copy can be of a kind that other apps take
  const shared = item.kind === "skill" && !item.bundle && usable.some(p => p.scope === "user");
  openDialog(`Deploy ${item.name}`, "Choose where it should be available. You see every step before anything changes.", [from && field("Copy from", from), picker.node, shared && modeField], [cancel(), h("button.btn.primary", { type: "submit" }, "Review")],
    () => confirmPlan({ action: "deploy", id: from ? from.value : usable[0].id, mode: mode.value, targets: picker.get() }, "Deploy"));
}

// ------------------------------------------------------------------ installing
function installMenu() {
  const choice = (title, about, open) => h("li", {}, h("div.grow", {}, h("b", {}, title), h("p", {}, about)), h("button.btn.small", { type: "button", onclick: open }, "Choose"));
  openDialog("Install", null, [h("ul.rows", {}, choice("Skill", `From GitHub, or a folder on this ${PC}`, installSkill), choice("MCP server", "Type its details or paste its JSON", addServer), choice("Plugin", "For Claude Code or Codex", installPlugin), LINUX ? choice("App or developer tool", "apt, Snap, Flatpak, npm, uv and more", () => installPackage("apt")) : choice("Developer tool", "Homebrew, npm, uv, pipx, Cargo and more", () => installPackage("brew")))], [cancel()]);
}
function installSkill() {
  const source = h("input", { type: "text", required: true, placeholder: "owner/repo, or ~/folder" });
  openDialog("Install a skill", "Looking it up downloads it to a holding folder. Nothing in it is run.", [field("GitHub repository or folder", source)], [cancel(), h("button.btn.primary", { type: "submit" }, "Look it up")], async () => { const at = turn, found = await api("skills/fetch", { source: source.value }); if (at === turn && dialog.open && !busy) pickSkills(found); });          // not over something else that was opened since
  source.focus();
}
function pickSkills(found) {
  const chosen = new Set(found.skills.length === 1 ? [found.skills[0].name] : []), picker = targetPicker("skill"), [mode, modeField] = modePicker(), preview = h("pre", { hidden: true });
  let reading;
  const read = async name => { const mine = reading = {}; preview.hidden = false; preview.textContent = "Loading…"; let text; try { text = `${name}\n\n${(await api(`skills/text?key=${found.key}&name=${encodeURIComponent(name)}`)).text ?? "It can’t be read."}`; } catch (error) { text = `${name}: ${error.message}`; } if (mine !== reading) return; preview.textContent = text; preview.scrollIntoView({ block: "nearest" }); };
  openDialog(`${plural(found.skills.length, "skill")} in ${found.source}`, null, [h("fieldset", {}, h("legend", {}, "Skills"), h("div.pick", {}, found.skills.map(s => h("label", {}, h("input", { type: "checkbox", checked: chosen.has(s.name), onchange: e => e.target.checked ? chosen.add(s.name) : chosen.delete(s.name) }), h("span", {}, s.name, " ", h("button.btn.quiet.small", { type: "button", onclick: () => read(s.name) }, "Read it")), h("small", {}, s.desc || "No description"), s.scripts.length > 0 && h("small", {}, `Includes ${plural(s.scripts.length, "script")}: ${s.scripts.join(", ")}`))))), preview, picker.node, modeField],
    [cancel(), h("button.btn.primary", { type: "submit" }, "Review")], () => confirmPlan({ action: "install_skills", key: found.key, names: [...chosen], mode: mode.value, targets: picker.get() }, "Install"));
}
function addServer() {
  let kind = "command";
  const name = h("input", { type: "text", placeholder: "my-server" }), command = h("input", { type: "text", placeholder: "npx" }), args = h("textarea", { placeholder: "One per line" }), url = h("input", { type: "url", placeholder: "https://example.com/mcp" }), json = h("textarea", { placeholder: '{ "mcpServers": { "name": { "command": "…" } } }' });
  const pairs = () => { const box = h("div"), add = () => box.append(h("div.pair", {}, h("input", { type: "text", placeholder: "Name", "aria-label": "Name" }), h("input", { type: "password", placeholder: "Value", autocomplete: "off", "aria-label": "Value" }), h("button.btn.small", { type: "button", onclick: e => e.target.parentNode.remove() }, "Remove"))); return { box, add, get: () => Object.fromEntries([...box.children].map(r => [r.children[0].value.trim(), r.children[1].value]).filter(([k]) => k)) }; };
  const env = pairs(), headers = pairs(), picker = targetPicker("mcp", null, null, () => kind === "url" ? "http" : kind === "json" && /"(url|serverUrl|httpUrl)"/.test(json.value) && (/"(type|transport)"\s*:\s*"sse"/.test(json.value) ? "sse" : "http"));
  const groups = { command: [field("Command", command), field("Arguments", args), h("div.field", {}, h("span", {}, "Variables"), env.box, h("button.btn.small", { type: "button", onclick: env.add }, "Add a variable"))], url: [field("Web address", url), h("div.field", {}, h("span", {}, "Headers"), headers.box, h("button.btn.small", { type: "button", onclick: headers.add }, "Add a header"))], json: [field("JSON from the server’s instructions", json)] };
  const area = h("div.stack");
  const type = h("select", { onchange: e => { kind = e.target.value; area.replaceChildren(...groups[kind]); picker.refill(); } }, h("option", { value: "command" }, `Runs on this ${PC} (a command)`), h("option", { value: "url" }, "Remote (a web address)"), h("option", { value: "json" }, "Paste its JSON"));
  area.append(...groups.command);
  openDialog("Add an MCP server", "Keys you type are written only to the settings files you choose.", [field("Name", name, "Can be left empty when you paste JSON."), field("Type", type), area, picker.node], [cancel(), h("button.btn.primary", { type: "submit" }, "Review")], () => {
    const server = kind === "json" ? json.value : kind === "url" ? { type: "http", url: url.value.trim(), headers: headers.get() } : { command: command.value.trim(), args: args.value.split("\n").map(a => a.trim()).filter(Boolean), env: env.get() };
    return confirmPlan({ action: "add_mcp", name: name.value, server, targets: picker.get() }, "Add");
  });
}
function installPlugin() {
  const app = h("select", {}, [["claude-code", "Claude Code"], ["codex", "Codex / ChatGPT"]].map(([v, t]) => h("option", { value: v }, t))), name = h("input", { type: "text", required: true, placeholder: "plugin@marketplace" });
  openDialog("Install a plugin", null, [field("App", app), field("Plugin", name, "For example codex@openai-codex. The marketplace must already be added in that app.")], [cancel(), h("button.btn.primary", { type: "submit" }, "Review")], () => confirmPlan({ action: "install_plugin", app: app.value, name: name.value }, "Install"));
}
function installPackage(manager) {
  const have = id => (state.data.managers.methods || []).some(m => m.id === id), ubuntu = [["apt", "apt (Ubuntu’s own)"], ["snap", "Snap (App Center)"], ["flatpak", "Flatpak (Flathub)"]].filter(([id]) => LINUX && have(id));
  const from = h("select", {}, [...ubuntu, ...(!LINUX || have("brew") ? [["brew", "Homebrew"], ["cask", "Homebrew cask"]] : []), ["npm", "npm"], ["pnpm", "pnpm"], ["bun", "Bun"], ["uv", "uv (Python tools)"], ["pipx", "pipx (Python tools)"], ["cargo", "Cargo (Rust)"], ["dotnet", ".NET tool"]].map(([v, t]) => h("option", { value: v, selected: v === manager }, t))), name = h("input", { type: "text", required: true, placeholder: "ripgrep" });
  openDialog(LINUX ? "Install an app or tool" : "Install a developer tool", "The panel looks the package up and shows you what it is before installing.", [field("From", from), field("Package name", name)], [cancel(), h("button.btn.primary", { type: "submit" }, "Look it up")], () => confirmPlan({ action: "install_package", manager: from.value, name: name.value }, "Install"));
  name.focus();
}
function cleanUnused(issue) {
  const rows = new Set(issue.items), ids = state.data.cleanup.filter(g => g.id === "app:" + appOf(issue.app).name).flatMap(g => g.items).filter(i => rows.has(i.item) && !i.kept).flatMap(i => i.places);          // the ones the Clean up page offers: no app that is here still reads them
  if (!ids.length) return toast("Nothing of it can go: another app still uses it, or it is protected");
  confirmPlan({ action: "remove", ids }, "Remove");
}

async function enter() {                                         // the word from the address is worth the key, once
  const reply = await fetch("/api/enter", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ word }) }).then(r => r.json());
  if (reply.key) sessionStorage.setItem(KEY, reply.key);
}
if (word) await enter().catch(() => {});
if (sessionStorage.getItem(KEY)) { load().then(() => { go(); setTimeout(poll, 1500); api("shown", { release: RELEASE }).catch(() => {}); }).catch(error => { if (!$(".lock-screen")) { $("#app").replaceChildren(h("p.boot", {}, error.message)); setTimeout(poll, 3000); } }); } else lockScreen();
