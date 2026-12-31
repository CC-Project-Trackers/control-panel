"""The current picture of this Mac: scans, groups what they find into items, and keeps a cache for a fast start."""

from __future__ import annotations

from collections import defaultdict
import json
import os
import re
import secrets
import threading
import time
from typing import Any

from . import changes, cleanup, guard, managers, safe_updates, scan_tools, system, updates, usage
from .apps import APPS, BY_ID, installed, which
from .paths import P, Shared, inside, private_dir, write_private
from .redact import MASK, VAULT, about, hide_words, safe_args, without_keys
from .scan_ai import Scan, app_list, asks_first, digest, plugin_is_on, starts, tell_apart
from .setups import Setups, resolve

FORMAT = 1
_busy = Shared("snapshot", loose=True)
_SHOWN = ("id", "path", "scope", "project", "apps", "status", "enabled", "lock", "link", "via", "added", "version", "hash", "files", "size", "mcp",
          "runs", "problem", "toggle", "events", "plugin", "plugin_scope", "extension", "includes", "policy", "risks", "modified")


def machine() -> dict[str, str]:
    """This Mac. Every snapshot carries it, so more Macs can be added later without changing the format."""
    name, os_name = system.machine()
    return {"id": _number(), "name": name, "os": os_name}


def _number() -> str:
    """Made up once, and only there to tell two computers with the same name apart."""
    file = private_dir(P.state) / "computer"
    try:
        if re.fullmatch(r"[0-9a-f]{32}", known := file.read_text().strip()):
            return known
    except (OSError, ValueError):
        pass
    write_private(file, number := secrets.token_hex(16))
    return number


class Store:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._scan_lock = threading.Lock()
        self._save_lock = threading.Lock()
        self.reading = threading.Lock()                       # one restore point is saved at a time
        self.machine = machine()
        self.active: list[dict[str, Any]] = []
        self.older: list[dict[str, Any]] = []
        self.tools: list[dict[str, Any]] = []
        self.projects: dict[str, dict[str, Any]] = {}
        self.warnings: dict[str, list[str]] = {}
        self.times: dict[str, float] = {}
        self.connectors: list[dict[str, str]] = []
        self.updates: dict[str, dict[str, Any]] = {}          # placement id: the newer version found by the last check
        self.unread: list[dict[str, str]] = []                # settings files with a mistake in them
        self.closed: list[str] = []                           # folders that could not be opened
        self.switches: dict[str, bool] = {}                   # project and plugin: whether it is on there, for projects that are only looked at when asked
        self.missed: list[str] = []                           # sources the last check could not reach
        self.stopped = False                                  # whether the last scan ended with an error
        self.tests: dict[str, dict[str, Any]] = {}            # placement id: how the last server test went
        self.usage: dict[str, Any] = {"seen": {}, "since": None}
        self.managers: dict[str, Any] = {}                    # the installers and languages themselves
        self.history, self.setups, self.kept = changes.History(), Setups(), cleanup.Kept()
        self.acts: list[tuple[float, dict[str, Any], str]] = []     # what this panel changed, to tell it from what others changed
        self.scanning: set[str] = set()
        self.version = 0
        self._built: tuple[int, dict[str, Any]] | None = None
        self._load()

    # -------------------------------------------------------- cache
    @property
    def _file(self):
        return P.state / "snapshot.json"

    def _load(self) -> None:
        try:
            data = json.loads(self._file.read_text(encoding="utf-8"))
            main = {key: type(getattr(self, key))(data[key]) for key in ("active", "older", "tools", "projects", "warnings", "times")}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return
        if data.get("format") == FORMAT and data.get("home") == str(P.home):
            for key, value in main.items():
                setattr(self, key, value)
            self.tools = scan_tools.from_before(self.tools)
            for p in (*self.active, *self.older):            # an earlier version did not look for passwords in these
                p["desc"] = about(p.get("desc"))
                if p["kind"] == "hook" and re.match(r"\w+=", p["name"]):
                    p["name"] = p["name"].partition("=")[0]
                if p["kind"] == "hook" and p.get("runs"):
                    p["runs"] = MASK if data.get("masked") != 1 and MASK in p["runs"] else hide_words(p["runs"])          # an earlier version hid one word of a longer password, and what is left can't be told from the rest
                if p["kind"] == "mcp" and isinstance((p.get("mcp") or {}).get("args"), list):
                    p["mcp"] = {**p["mcp"], "args": safe_args(p["mcp"]["args"])}
                    if isinstance((p.get("risks") or {}).get("unpinned"), dict):
                        p["risks"]["unpinned"]["name"] = without_keys(str(p["risks"]["unpinned"].get("name") or ""))
                    p["runs"] = starts(p["mcp"]) if {"command", "url", "transport"} <= set(p["mcp"]) else p.get("runs")
            for key in ("connectors", "updates", "missed", "tests", "usage", "managers", "unread", "switches"):       # added after the first version
                setattr(self, key, data.get(key, getattr(self, key)))
            self.version = 1

    def _save(self) -> None:
        with self._save_lock:
            private_dir(P.state)
            body = json.dumps({"format": FORMAT, "masked": 1, "home": str(P.home), "active": self.active, "older": self.older, "tools": self.tools,
                               "projects": self.projects, "warnings": self.warnings, "times": self.times, "connectors": self.connectors,
                               "updates": self.updates, "missed": self.missed, "tests": self.tests, "usage": self.usage, "managers": self.managers, "unread": self.unread, "switches": self.switches})
            with _busy:
                try:
                    theirs = json.loads(self._file.read_text(encoding="utf-8"))
                    older = theirs.get("home") == str(P.home) and all(self.times.get(k, 0) < v for k, v in theirs["times"].items() if k in ("ai", "tools"))
                except (OSError, ValueError, KeyError, TypeError, AttributeError):
                    older = False
                if not older:                            # another open panel has looked since, and what it found is newer
                    write_private(self._file, VAULT.scrub(body))

    # -------------------------------------------------------- scanning
    def refresh(self, *parts: str, only: set[str] | None = None, projects: set[str] | None = None) -> None:
        """parts: "ai" (quick, known project folders), "walk" (also look for new projects), "tools", "older", "updates".

        `projects` are the folders a change that was just made here touched.
        """
        with self._scan_lock:
            self.scanning = set(parts)
            self.version += 1
            guard.reload()
            try:
                if "older" in parts or projects:             # somebody asked for these, so they may be read now
                    asked_for = [p for p in self.active if p["kind"] == "plugin" and p["project"] and asks_first(p["project"]) and ("older" in parts or p["project"] in projects)]
                    now = {f"{p['project']}\n{p['plugin']}": plugin_is_on({**p, "of": p["plugin"]}) for p in asked_for if p.get("plugin")}
                    if now:
                        self.switches = {**{k: v for k, v in self.switches.items() if k not in now}, **{k: v for k, v in now.items() if v is not None}}
                        parts = (*parts, "ai")
                if "ai" in parts or "walk" in parts:
                    known = None if "walk" in parts or not self.projects else [p for p in self.projects.values() if not p.get("older")]
                    asked = scan_tools.connectors() if "walk" in parts else None
                    self.connectors = self.connectors if asked is None else asked
                    result = Scan(projects=known, connectors=self.connectors, switches=self.switches).run()
                    if "walk" in parts and asked is None and P.real_home and which("claude"):
                        result.warnings.append("Claude Code did not list your account’s connectors, so that list may be out of date")
                    if "walk" in parts:
                        self.usage = usage.collect()
                    # A settings file that could not be read (an app may be writing it) keeps what it listed before.
                    # The same goes for what is in a folder that could not be opened.
                    seen = {p["id"] for p in result.placements}
                    result.placements += [p for p in self.active if p["id"] not in seen and (p["path"] in result.unread or any(inside(p["path"], c) for c in result.closed))]
                    if self.times.get("ai"):
                        self.history.add(changes.between(self.active, result.placements, self._acts("ai")), self.times["ai"])
                    with self._lock:
                        kept = {k: v for k, v in self.projects.items() if v.get("older") or any(inside(k, c) for c in result.closed)}
                        self.active, self.projects = result.placements, {**kept, **result.projects}
                        here = {p["id"] for p in self.active}
                        self.tests = {k: v for k, v in self.tests.items() if k in here}
                        self.warnings["ai"], self.unread, self.closed = result.warnings, result.trouble, sorted(result.closed)
                        self.times["ai"] = time.time()
                        self.scanning -= {"ai", "walk"}
                        self.version += 1
                touched = {p["project"] for p in self.older} & (projects or set())
                if touched:                                  # only those folders; a full look at the older ones takes minutes
                    again = Scan(older=True, projects=[{"path": p, "archived": True} for p in sorted(touched)]).run()
                    with self._lock:
                        self.older = [p for p in self.older if p["project"] not in touched] + again.placements
                if "updates" in parts:
                    self._scan_tools()                       # something may have been updated outside the panel since the last look
                    found, self.missed = updates.check(self.tools, self.active, lambda text: None, self.managers, self.updates)
                    for place, hit in found.items():
                        hit.setdefault("for", _stamp(self.find(place) or {"version": hit.get("have")}))          # one from an earlier check keeps its own
                    self.updates, self.times["updates"] = found, time.time()
                    first = self.warnings["tools"]
                    self._scan_tools({"brew", "macapp", "apt"})
                    self.warnings["tools"] = list(dict.fromkeys([*first, *self.warnings["tools"]]))          # what went wrong in the first look is still so
                elif "tools" in parts:
                    self._scan_tools(only)
                if "older" in parts:
                    result = Scan(older=True).run()
                    tell_apart([dict(p) for p in self.active], result.placements)
                    with self._lock:
                        self.older = result.placements
                        kept = {k: v for k, v in self.projects.items() if not v.get("older")}
                        self.projects = {**{k: {**v, "older": True, "archived": True} for k, v in result.projects.items()}, **kept}
                        self.times["older"] = time.time()
                self.stopped = False
                self.warnings.pop("scan", None)
                self._save()
            except Exception as error:
                self.stopped = True
                self.warnings["scan"] = [f"The last scan stopped part-way ({type(error).__name__}), so this list can be out of date. Press Rescan"]
                raise
            finally:
                self.scanning = set()
                self.version += 1

    def will_change(self, did: dict[str, Any], title: str) -> None:
        """Told before a change starts, because a scan that is already running may be the one that notices it."""
        self.acts = [(time.time(), did, title), *self.acts][:200]

    def _acts(self, part: str) -> list[tuple[dict[str, Any], str]]:
        return [(did, title) for when, did, title in self.acts if when > self.times[part] - 60]

    def _scan_tools(self, only: set[str] | None = None) -> None:
        tools, warnings = scan_tools.scan(only, self.tools)
        self.managers = managers.scan(tools) if P.real_home else self.managers
        if self.times.get("tools"):
            # The first scan that knows Mac apps does not report all of them as new, nor their casks as gone.
            first = not any(t["kind"] == "macapp" for t in self.tools)
            before, after = [t for t in self.tools if not (first and t.get("installs"))], [t for t in tools if not (first and t["kind"] == "macapp")]
            self.history.add(changes.between(before, after, self._acts("tools"), self.times["tools"]), self.times["tools"])
        with self._lock:
            self.tools, self.warnings["tools"] = tools, warnings
            self.times["tools"] = time.time()
            self.scanning -= {"tools"}
            self.version += 1

    def refresh_soon(self, *parts: str) -> bool:
        if self._scan_lock.locked():
            return False
        threading.Thread(target=self.refresh, args=parts, daemon=True).start()
        return True

    # -------------------------------------------------------- lookups (server side only)
    def find(self, placement_id: str) -> dict[str, Any] | None:
        with self._lock:
            return next((p for group in (self.active, self.tools, self.older) for p in group if p["id"] == placement_id), None)

    def all_skills(self) -> list[dict[str, Any]]:
        with self._lock:
            return [p for p in self.active + self.older if p["kind"] == "skill"]

    def update_for(self, p: dict[str, Any]) -> dict[str, Any] | None:
        """The newer version on record for this item, unless it has changed since the check."""
        if p.get("outdated"):
            return {"name": p["name"], "have": p["version"], "latest": p.get("latest") or "newer version"}
        hit = self.updates.get(p["id"])
        return hit if hit and hit.get("for") == _stamp(p) else None

    def _twins(self, p: dict[str, Any]) -> list[dict[str, Any]]:
        """This server and the ones that are set up in exactly the same way for the whole computer, because one test counts for all of them."""
        if not p.get("exact") or p["scope"] != "user" or p["bundle"] or str((p.get("mcp") or {}).get("command") or "").startswith("."):
            return [p]
        return [p, *(q for q in self.active if q["id"] != p["id"] and q.get("exact") == p["exact"] and q["scope"] == "user" and not q["bundle"])]

    def remember_test(self, placement_id: str, result: dict[str, Any], tested: dict[str, Any] | None = None) -> None:
        """`tested` is the server as it was started. A scan can have found other settings while the test was going on, and the answer says nothing about those."""
        with self._lock:
            now = self.find(placement_id) or {"id": placement_id}
            stamp = _server(tested or now)
            for p in self._twins(now) if stamp == _server(now) else [now]:
                self.tests[p["id"]] = {**result, "for": stamp if p is now else _server(p)}
            self.version += 1
        if not self._scan_lock.locked():
            self._save()

    # -------------------------------------------------------- what the browser gets
    def public(self) -> dict[str, Any]:
        with self._lock:
            if self._built and self._built[0] == self.version:
                return self._built[1]
            built = self._build()
            self._built = (self.version, built)
            return built

    def _build(self) -> dict[str, Any]:
        items = _group(self.active + self.older)
        tools = [_tool_item(t) for t in self.tools]
        _link_tools(items, tools, self.active)
        places = {p["id"]: p for p in self.active + self.tools}
        older = {p["id"]: p for p in self.older if p["kind"] == "mcp" and p.get("keys")}
        came = {c.get("place"): str(c["time"])[:10] for c in reversed(self.history.rows) if c.get("what") == "added"}
        for item in items + tools:
            self._annotate(item, places)
            for p in item["placements"]:                     # also in the older folders: a server there can be tested one at a time
                if item["kind"] == "mcp" and p["id"] in older:
                    p["stamp"] = server_stamp(older[p["id"]])
            for p in item["placements"]:                     # a server is a line in a file, which has no date of its own
                if item["kind"] == "mcp" and not p.get("added") and came.get(p["id"]):
                    p["added"] = came[p["id"]]
        projects = sorted(({**p, "path": P.tilde(p["path"])} for p in self.projects.values()), key=lambda p: (p["archived"], p["path"].lower()))
        data = {
            "version": self.version, "machine": self.machine, "scanning": sorted(self.scanning), "times": self.times,
            "warnings": [w for group in self.warnings.values() for w in group], "apps": app_list(), "projects": projects,
            "items": items + tools, "attention": _attention(items + tools) + [{"type": "file", "title": P.tilde(u["path"]), "kind": "file", "file": u["path"], "detail": f"It has a mistake in it, so apps can’t read it: {u['problem']}", "paths": []} for u in self.unread], "missed": self.missed, "usageSince": self.usage.get("since"),
            "managers": self._managers(),
            "cleanup": cleanup.groups(items + tools, {p["path"] for p in projects if p["archived"] or p.get("older")},
                                      {a.id: a.name for a in APPS if not installed(a)}, self.kept.all(), since=self.usage.get("since")),
            "setups": self._setups(), "changes": self.history.rows[:400],
        }
        return VAULT.scrub_data(data)

    def _annotate(self, item: dict[str, Any], places: dict[str, dict[str, Any]]) -> None:
        """Add what the update check, server tests and usage records say about one item."""
        for shown in item["placements"]:
            p = places.get(shown["id"])
            hit = p and self.update_for(p)
            if hit:
                shown["update"] = {"have": hit.get("have"), "latest": hit["latest"], "edited": bool(hit.get("edited")), "blocked": updates.blocked(p) if p.get("manager") else p["lock"],
                                   "bulk": not safe_updates.rule(p, hit), "yours": updates.by_hand(p)}
            test = last_test(self, p) if p else None          # an answer about earlier settings says nothing about these
            if p and p["kind"] == "mcp" and p.get("keys"):
                shown["stamp"] = server_stamp(p)
            if test:
                shown["test"] = {k: v for k, v in test.items() if k != "for"}
        if item["kind"] in ("skill", "mcp", "plugin", "agent", "connector"):
            mine = [p for p in item["placements"] if p["id"] in places]
            apps = {a["id"] for p in mine for a in p["apps"] if p.get("enabled", True)}
            item["used"] = usage.lookup(self.usage["seen"], item["kind"], item["name"], (item["bundle"] or {}).get("name"), mine[0].get("plugin") if mine else None)
            item["tracked"] = bool(apps & ({"claude-code"} if item["kind"] in ("plugin", "agent") else {"claude-code", "codex"})) and item["kind"] != "connector"
            costs = [places[p["id"]]["cost"] for p in mine if places[p["id"]].get("cost")]
            tested = [p["test"]["tokens"] for p in mine if p.get("test", {}).get("tokens")]
            item["cost"] = max(costs, key=lambda c: c["used"]) if costs else {"tools": max(tested)} if tested else None

    def _managers(self) -> dict[str, Any]:
        def newest(row: dict[str, Any], key: str) -> dict[str, Any]:
            hit = self.updates.get(key)
            return {**row, "latest": hit["latest"]} if hit and hit.get("have") == row["version"] else row
        data = self.managers
        return {**data, "npx": [newest(d, f"npx:{d['id']}") for d in data.get("npx", [])],
                "pip": [{**place, "packages": [newest(r, f"pip:{place['id']}:{r['name']}") for r in place["packages"]]} for place in data.get("pip", [])]}

    def _setups(self) -> list[dict[str, Any]]:
        out = []
        for setup in self.setups.all():
            rows = [{"kind": i["kind"], "name": i["name"], "place": found["id"] if (found := resolve(i, self.active)) else None} for i in setup["items"]]
            out.append({"id": setup["id"], "name": setup["name"], "items": rows})
        return out


def _server(p: dict[str, Any]) -> str:
    """Changes with everything that decides whether a server works: a new key or another folder as well."""
    return digest(p.get("runs"), p.get("exact"), p.get("cwd"), p.get("project"))


def server_stamp(p: dict[str, Any]) -> str:
    """The same for the page: it sends this back with "Test it", so that what runs is what the person saw. It says nothing about the keys."""
    return _server(p)


def last_test(store: "Store", p: dict[str, Any]) -> dict[str, Any] | None:
    """How the last test went, when it was about these settings."""
    test = store.tests.get(p["id"])
    return test if test and test.get("for") == _server(p) else None


def _stamp(p: dict[str, Any]) -> list[Any]:
    return [p.get("version"), p.get("plain") or p.get("hash")]


def _public_placement(p: dict[str, Any]) -> dict[str, Any]:
    out = {k: p[k] for k in _SHOWN if p.get(k) not in (None, "", [])}
    out["apps"] = p["apps"]
    for key in ("path", "link", "project", "runs", "via"):
        if out.get(key):
            out[key] = P.shorten(out[key])
    out["folder"] = os.path.basename(p["project"]) if p.get("project") else None
    return out


def _group(placements: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for p in placements:
        bundle = p["bundle"]
        key = digest(p["kind"], p["name"].lower(), bundle["name"] if bundle else "")
        groups[key].append(p)
    items = []
    for key, group in groups.items():
        # Describe the item from its best copy: a real folder in the home folder beats a link or a project copy.
        best = min(group, key=lambda p: (p["status"] == "broken", p["scope"] == "project", bool(p.get("link")), not p["desc"]))
        pick = lambda field: best.get(field) or next((p[field] for p in group if p.get(field)), None)  # noqa: E731
        hashes = {p["hash"] for p in group if p.get("hash") and not p.get("link")}
        apps = sorted({a["id"] for p in group for a in p["apps"]}, key=lambda a: [x.id for x in APPS].index(a))
        statuses = {p["status"] for p in group}
        items.append({
            "id": key, "kind": best["kind"], "name": best["name"], "desc": pick("desc") or "", "source": pick("source"), "url": pick("url"),
            "version": pick("version"), "bundle": best["bundle"], "via": P.shorten(best["via"]), "added": pick("added"), "apps": apps,
            "status": "broken" if "broken" in statuses else "ok" if "ok" in statuses else next(iter(statuses)), "variants": len(hashes),
            "removable": any(not p["lock"] for p in group), "placements": [_public_placement(p) for p in group],
        })
    order = {"skill": 0, "mcp": 1, "plugin": 2}
    return sorted(items, key=lambda i: (order.get(i["kind"], 3), all(p["scope"] == "project" for p in i["placements"]), i["name"].lower()))


def _tool_item(tool: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in tool.items() if k not in ("path", "link", "apps", "scope", "project", "enabled", "packages", "places", "root", "born")}
    return {**out, "apps": [], "variants": 0, "removable": not tool["lock"], "usedBy": [], "packages": tool.get("packages"), "via": P.shorten(tool["via"]), "where": [P.tilde(p) for p in tool.get("places") or []],
            "placements": [{**_public_placement(tool), "folder": None}]}


def _link_tools(items: list[dict[str, Any]], tools: list[dict[str, Any]], placements: list[dict[str, Any]]) -> None:
    """Which MCP servers and hooks run each tool, and so which apps depend on it."""
    by_bin: dict[str, list[dict[str, Any]]] = {}
    for tool in sorted(tools, key=lambda t: t["manager"] == "cli"):
        for name in tool.get("bins") or []:
            by_bin.setdefault(name, []).append(tool)
    item_of = {p["id"]: item for item in items for p in item["placements"]}
    for p in placements:
        if p["kind"] not in ("mcp", "hook") or not p.get("runs") or (p["kind"] == "mcp" and not (p.get("mcp") or {}).get("command")):
            continue
        command = p["mcp"]["command"] if p["kind"] == "mcp" else p["runs"].split(" ")[0]
        command = command.strip("\"'")
        found = by_bin.get(os.path.basename(command), [])
        if len(found) > 1:                                    # two tools with one command: the one it really starts, or all of them when that can't be told
            real = os.path.realpath(which(command) or command)
            found = [t for t in found if any(real == (own := os.path.realpath(P.expand(str(w)))) or inside(real, own) for w in (t["placements"][0].get("path"), *t.get("where", ())) if w)] or found
        for tool in found:
            if command.startswith("/") and tool["manager"] != "cli" and not which(command):
                continue
            item = item_of[p["id"]]
            entry = next((u for u in tool["usedBy"] if u["item"] == item["id"]), None)
            if not entry:
                entry = {"item": item["id"], "kind": p["kind"], "name": p["name"], "apps": []}
                tool["usedBy"].append(entry)
            entry["apps"] = sorted({*entry["apps"], *(a["id"] for a in p["apps"])})
            tool["apps"] = sorted({*tool["apps"], *entry["apps"]})


def _attention(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    unused: dict[str, list[str]] = defaultdict(list)
    missing_apps = {a.id for a in APPS if not installed(a)}
    late = tuple(f"~/{name}/" for name in ("Downloads", *(() if system.LINUX else ("Desktop", "Documents")), *guard.folders("older_folders")))
    archived = lambda p: (p.get("project") or "").startswith(late)  # noqa: E731
    for item in items:
        broken = [p for p in item["placements"] if p["status"] == "broken" and not archived(p)]
        if broken:
            out.append({"type": "broken", "item": item["id"], "title": item["name"], "kind": item["kind"],
                        "detail": broken[0].get("problem") or "The link points to a folder that no longer exists", "paths": [p["path"] for p in broken]})
        failed = [p for p in item["placements"] if (p.get("test") or {}).get("state") == "failed" and p["scope"] == "user"]
        if failed and not broken:
            out.append({"type": "failed", "item": item["id"], "title": item["name"], "kind": item["kind"], "detail": f"It did not work when it was last tested. {failed[0]['test']['note']}", "paths": []})
        user = [p for p in item["placements"] if p["scope"] == "user"]
        if len({p["hash"] for p in user if p.get("hash")}) > 1 and not item["bundle"]:
            out.append({"type": "differs", "item": item["id"], "title": item["name"], "kind": item["kind"],
                        "detail": "Your apps have different versions of this. Open it to see which copy is which.", "paths": []})
        for p in user:
            if p["apps"] and all(a["id"] in missing_apps for a in p["apps"]) and not p.get("lock"):
                unused[p["apps"][0]["id"]].append(item["id"])
    for app_id, ids in unused.items():
        name = BY_ID[app_id].name
        out.append({"type": "unused", "app": app_id, "title": f"{name} is not installed", "kind": "app", "items": sorted(set(ids)),
                    "detail": f"{len(set(ids))} item{'s are' if len(set(ids)) != 1 else ' is'} still in its folder, where nothing uses {'them' if len(set(ids)) != 1 else 'it'}."})
    return out
