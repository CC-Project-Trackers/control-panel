"""Read-only scan of AI skills, MCP servers, plugins, agents, hooks and editor extensions.

Nothing here starts a program or changes a file. Every place an item exists is a "placement"; placements with the
same kind, name and parent are shown as one item.
"""

from __future__ import annotations

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import glob
import hashlib
import io
import json
import os
from pathlib import Path
import re
from typing import Any, Iterator

from . import guard, keys, system
from .apps import APPS, BY_ID, SUPPORT, App, canonical, installed, mcp_readers, public_mcp, readers, which
from .configio import ConfigError, load
from .paths import P, inside, is_dataless, private_dir, read_text, write_private
from .redact import VAULT, about, hide_words, rows, safe_url, table, without_keys
from .safety import exposure, risks
from .system import born

PRUNE = {"node_modules", ".git", ".venv", "venv", "env", "__pycache__", "site-packages", "dist", "build", "target", "Pods",
         "DerivedData", "Library", "vendor", ".next", ".turbo", ".cache", "worktrees"}
MARKERS = {".claude", ".agents", ".codex", ".cursor", ".grok", ".gemini", ".opencode", ".github", ".kiro", ".factory", ".vscode",
           ".mcp.json", "opencode.json"}
ARCHIVE = re.compile(r"(?i)(^|[ _.-])(trash|archived?|old|backups?|preserved|recreated|cleanup)([ _.-]|$)")
_PLAIN = {"Music", "Pictures", "Videos", "Templates", "Public", "snap", "Downloads", *(() if system.LINUX else ("Desktop", "Documents", "Movies", "Applications", "Library"))}         # what is in every home folder


def _everywhere() -> bool:
    """There is no usual place for projects, so it is every folder in the home folder, unless the rules name some."""
    return not guard.folders("project_folders")


def _roots() -> tuple[tuple[str, int, bool], ...]:
    """(folder, how deep to look, whether it only counts as an older folder)."""
    late = guard.folders("older_folders")
    older = (*((name, 6, True) for name in (*late, *(() if system.LINUX else ("Desktop", "Documents")))), ("Downloads", 5, True))
    if _everywhere():
        return (*((name, 6, False) for f in _folders(P.home) if (name := os.path.basename(f)) not in _PLAIN and name not in late), *older)
    return (*((name, 8, False) for name in dict.fromkeys((*guard.folders("project_folders"), "Developer", "Projects"))), *older)


SYNCED = "Synced from your Claude account: remove it on claude.ai, or it comes back"


def digest(*parts: Any) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:16]


def iso(timestamp: float | None) -> str | None:
    return datetime.fromtimestamp(timestamp, timezone.utc).date().isoformat() if timestamp else None


def front_matter(path: str | Path) -> dict[str, str]:
    """Top-level keys from the YAML block of a SKILL.md or agent file, including folded text."""
    match = re.match(r"^\ufeff?---\s*\n(.*?)\n---", read_text(path, 16000) or "", re.S)
    out: dict[str, str] = {}
    lines, i = match.group(1).split("\n") if match else [], 0
    while i < len(lines):
        key = re.match(r"^([A-Za-z_-]+):\s*(.*)$", lines[i])
        i += 1
        if not key:
            continue
        value = key.group(2).strip()
        block = value in ("", ">", "|", ">-", "|-", ">+", "|+")
        if block or not re.match(r'^["\'].*["\']$', value):
            parts = [] if block else [value]
            while i < len(lines) and (lines[i].startswith((" ", "\t")) or not lines[i].strip()):
                parts.append(lines[i].strip())
                i += 1
            value = " ".join(p for p in parts if p)
        if value.startswith('"') and value.endswith('"') and "\\" in value:
            try:
                value = json.loads(value)
            except ValueError:
                pass
        out.setdefault(key.group(1).lower(), str(value).strip().strip("\"'"))
    return out


def entry_lock(name: str, entry: dict[str, Any], path: str | Path, project: str | None) -> str | None:
    """Why this server can't be changed where it is now. The scan goes by it, and so does everything that would replace the entry."""
    info = public_mcp(entry)
    if re.search(r"ChatGPT\.app|Codex Computer Use\.app", info["command"] or ""):
        return "Added and managed by the ChatGPT app"
    return guard.lock_reason(*(P.tilde(a) for a in (info["command"] or "", info["url"] or "", *info["args"])), P.tilde(str(entry.get("cwd") or ""))) or file_lock(path, project) or guard.lock_reason(name) or guard.named("mcp-server", name)


def file_lock(path: str | Path, project: str | None) -> str | None:
    """Why nothing in this settings file can be changed: where it really is counts, not where a link to it is."""
    real = os.path.realpath(path)
    if project and inside(path, project) and os.path.lexists(path) and not inside(real, os.path.realpath(project)):          # Claude Code keeps servers of a project in its own file, which is no link
        return f"This project only links to it. The file itself is {P.tilde(real)}, so change it there"
    return guard.lock_reason(P.tilde(path), P.tilde(real), P.tilde(project) if project else None)


def clean(text: Any, limit: int = 600) -> str:
    text = re.sub(r"\s+", " ", str(text or "")).strip()
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + "…"


class Scan:
    def __init__(self, *, older: bool = False, projects: list[dict[str, Any]] | None = None,
                 connectors: list[dict[str, str]] | None = None, switches: dict[str, bool] | None = None) -> None:
        self.live_connectors = connectors or []
        self.switches = switches or {}     # which plugins of projects in the older folders are on, from when the person last asked for those
        self.known = projects              # project folders from the last walk; None walks the disk again
        self.older = older                 # True: only the older folders (Desktop, Documents, archives); slow
        self.ids: set[str] = set()
        self.placements: list[dict[str, Any]] = []
        self.projects: dict[str, dict[str, Any]] = {}
        self.warnings: list[str] = []
        self.locks: dict[str, dict[str, Any]] = {}
        self.trouble: list[dict[str, str]] = []          # the same, with what is wrong
        self.unread: set[str] = set()       # settings files that could not be read this time
        self.closed: set[str] = set()       # folders that could not be opened this time
        _CLOSED.clear()
        self.origins = table(self._json(P.state / "origins.json"))

    # -------------------------------------------------------- helpers
    def _json(self, path: str | Path) -> Any:
        try:
            return load(path)
        except ConfigError as error:
            self.warnings.append(f"Could not read {P.tilde(path)}: {error}")
            self.unread.add(str(path))
            self.trouble.append({"path": str(path), "problem": str(error)})
            return {}

    def put(self, kind: str, name: str, path: str | Path, *, apps: list[dict[str, str]], desc: str = "", project: str | None = None,
            bundle: dict[str, str] | None = None, lock: str | None = None, status: str = "ok", part: str = "", **more: Any) -> dict[str, Any]:
        path = str(path)
        placement = {
            "id": digest(kind, name, path, project, part), "kind": kind, "name": name, "path": path, "desc": clean(desc),
            "scope": "project" if project else "user", "project": project, "apps": apps, "bundle": bundle,
            "lock": lock or guard.lock_reason(name, P.tilde(path), P.tilde(os.path.realpath(path)), P.tilde(project) if project else None) or (guard.named("agent-skill", name) if kind == "skill" else None), "status": status, "enabled": True, **more,
        }
        if placement["id"] not in self.ids:
            self.ids.add(placement["id"])
            self.placements.append(placement)
        return placement

    # -------------------------------------------------------- skills
    def _lock_source(self, name: str, project: str | None) -> dict[str, Any] | None:
        base = project or ""
        if base not in self.locks:
            data = table(self._json(Path(project) / "skills-lock.json") if project else self._json(P.expand(".agents/.skill-lock.json")))
            self.locks[base] = table(table(data).get("skills"))
        entry = self.locks[base].get(name)
        return entry if isinstance(entry, dict) else None

    def skill(self, folder: Path, *, apps: list[dict[str, str]], project: str | None = None, name: str | None = None,
              bundle: dict[str, str] | None = None, lock: str | None = None, via: str | None = None, source: str | None = None) -> None:
        name = name or folder.name
        link = os.path.realpath(folder) if folder.is_symlink() else None
        if link and not os.path.exists(link):
            self.put("skill", name, folder, apps=apps, project=project, bundle=bundle, lock=lock, status="broken", link=link,
                     via="Link to a folder that no longer exists")
            return
        doc = folder / "SKILL.md"
        meta, text = front_matter(doc), read_text(doc)
        files = [f for f in folder.rglob("*") if f.name != ".DS_Store" and f.is_file()][:2000] if text is not None else []
        try:
            stats = [(str(f.relative_to(folder)), f.stat()) for f in files]
            sizes, modified = sorted((name, s.st_size) for name, s in stats), max((s.st_mtime for _, s in stats), default=None)
        except OSError:
            sizes, modified = [], None
        url, added, repo_path, repo_hash, branch = None, None, None, None, None
        real = str(link or folder)
        origin = self.origins.get(P.tilde(real)) if isinstance(self.origins, dict) else None
        record = None if bundle else self._lock_source(name, project)
        shared = (Path(project) if project else P.home) / ".agents/skills" / name
        if record and not inside(real, os.path.realpath(shared)) and (os.path.lexists(shared) or not _as_recorded(real, record)):          # the list is about the copy in .agents, and this is another skill with the same name
            record = None
        if record:
            source = source or without_keys(str(record.get("source") or "")) or None
            url = without_keys(record["sourceUrl"]) if str(record.get("sourceUrl", "")).startswith("https://") else None
            added = str(record.get("installedAt") or "")[:10] or None
            repo_path, repo_hash = os.path.dirname(str(record.get("skillPath") or "")) or None, record.get("skillFolderHash")
            branch = record.get("ref") or record.get("branch")
        if origin:
            source, added = source or origin.get("source"), origin.get("date")
            url = without_keys(str(origin.get("url") or "")) or url
            repo_path, repo_hash, branch = origin.get("path"), origin.get("hash"), origin.get("branch")
        if not via:
            if link:
                via = f"Link to {P.tilde(link)}"
            elif origin:
                via = "Installed with this panel"
            elif record:
                via = "Installed with the skills CLI (npx skills)"
            elif "hindsight" in name:
                via = "Installed by Hindsight"
            elif (folder / ".aws-skill-metadata").exists():
                via, source = "Installed by the AWS CLI", source or "Amazon Web Services"
            elif project:
                via = "Kept in the project folder"
            else:
                via = "Copied in; no install record"
        try:
            added = added or iso(born(folder.lstat()))
        except OSError:
            pass
        source = source or meta.get("author") or None
        # What apps keep in every conversation is the name and description; the rest is read only when the skill is used.
        always = 0 if meta.get("disable-model-invocation", "").lower() == "true" else (len(name) + len(meta.get("description", ""))) // 4
        self.put("skill", name, folder, apps=apps, desc=about(meta.get("description", "")), project=project, bundle=bundle, lock=lock,
                 status="cloud" if text is None and is_dataless(doc) else "ok", link=link, via=via, source=source, url=url, added=added,
                 version=meta.get("version"), hash=digest(text, sizes) if text is not None else None, files=len(files),
                 size=sum(s for _, s in sizes), repo_path=repo_path, repo_hash=repo_hash, branch=branch if isinstance(branch, str) and re.fullmatch(r"[\w][\w./-]*", branch) else None, modified=iso(modified), cost={"always": always, "used": len(text or "") // 4})

    def skill_folder(self, root: Path, *, apps: list[dict[str, str]], project: str | None = None, **more: Any) -> None:
        for entry in _entries(root):
            if entry.name.startswith(".") or not (entry.is_symlink() or entry.is_dir()):
                continue
            if entry.name == "synced" and not project:
                for skill in sorted(entry.glob("*/*/SKILL.md")):
                    self.skill(skill.parent, apps=apps, bundle={"kind": "account", "name": "Claude account"}, lock=SYNCED,
                               via="Synced from your Claude account")
            elif not os.path.exists(entry) or (entry / "SKILL.md").exists():
                self.skill(entry, apps=apps, project=project, **more)
            else:
                for child in _entries(entry):
                    if (child / "SKILL.md").exists():
                        self.skill(child, apps=apps, project=project, **more)

    # -------------------------------------------------------- MCP servers, agents, hooks
    def mcp_file(self, path: Path, key: str, *, apps: list[dict[str, str]], project: str | None = None) -> None:
        if not path.exists():
            return
        data = self._json(path)
        servers = data.get(key) if isinstance(data, dict) else None
        for name, entry in (servers or {}).items() if isinstance(servers, dict) else ():
            if isinstance(entry, dict):
                self.mcp(name, entry, path, [key], apps=apps, project=project)

    def mcp(self, name: str, entry: dict[str, Any], path: Path, keys: list[str], *, apps: list[dict[str, str]], project: str | None = None,
            bundle: dict[str, str] | None = None, lock: str | None = None, via: str | None = None) -> None:
        info, own = public_mcp(entry), what_runs(entry)
        command = info["command"] or ""
        lock = lock or entry_lock(name, entry, path, project)
        missing = bool(command) and not command.startswith("./") and "$" not in command and not which(command)
        owner = BY_ID[apps[0]["id"]] if apps else None
        enabled = not (entry.get("disabled") is True or entry.get("enabled") is False)
        self.put("mcp", name, path, apps=apps, desc=str(entry.get("description") or ""), project=project, bundle=bundle, lock=lock, risks=risks(entry),
                 part=".".join(keys), status="broken" if missing else "ok" if enabled else "off", enabled=enabled, mcp=info, **own, keys=keys, via=via or f"Listed in {P.tilde(path)}", toggle=owner.toggle if owner and not bundle else None,
                 problem=f"The command “{os.path.basename(command)}” is not on this {system.COMPUTER}" if missing else None)

    def documents(self, kind: str, root: Path, *, apps: list[dict[str, str]], project: str | None = None,
                  bundle: dict[str, str] | None = None, lock: str | None = None) -> None:
        for _ in os.walk(root, onerror=_closed):             # rglob says nothing about a folder that it can't open
            pass
        for path in sorted(root.rglob("*")) if root.is_dir() else ():
            if path.suffix not in (".md", ".mdc", ".toml") or path.name.lower() == "readme.md" or not (path.is_file() or path.is_symlink()):
                continue
            meta = front_matter(path)
            text = read_text(path)
            name = str(path.relative_to(root).with_suffix(""))
            self.put(kind, name, path, apps=apps, desc=about(meta.get("description") or _first_line(text)), project=project, bundle=bundle, lock=lock,
                     status="broken" if path.is_symlink() and not path.exists() else "ok", hash=digest(text) if text is not None else None,
                     link=os.path.realpath(path) if path.is_symlink() else None, via="Kept in the project folder" if project else "File in the app’s folder",
                     added=iso(born(path.lstat())), modified=iso(path.lstat().st_mtime), files=1)

    def hook_file(self, path: Path, *, apps: list[dict[str, str]], project: str | None = None) -> None:
        data = self._json(path) if path.exists() else {}
        found: dict[str, dict[str, Any]] = {}
        for event, command in hook_commands(data.get("hooks", data if path.name != "settings.json" else {}) if isinstance(data, dict) else {}):
            name = _hook_name(command)
            entry = found.setdefault(name, {"events": [], "command": hide_words(command)})
            if event not in entry["events"]:
                entry["events"].append(event)
        for name, entry in found.items():
            self.put("hook", name, path, apps=apps, project=project, desc="Runs on: " + ", ".join(entry["events"]), part=name,
                     runs=entry["command"], events=entry["events"], via=f"Listed in {P.tilde(path)}",
                     lock=guard.lock_reason(name, entry["command"]) or "Hooks are view-only in this version")

    # -------------------------------------------------------- plugins
    def plugin(self, folder: Path, app_id: str, plugin_id: str, *, enabled: bool = True, project: str | None = None, lock: str | None = None,
               via: str = "", version: str | None = None, added: str | None = None, scope: str = "user", ref: str | None = None,
               title: str | None = None, unsure: bool = False) -> None:
        manifest: dict[str, Any] = {}
        for sub in (".codex-plugin", ".claude-plugin", ".cursor-plugin", ".plugin", ""):
            if (folder / sub / "plugin.json").exists():
                manifest = table(self._json(folder / sub / "plugin.json"))
                break
        look = manifest.get("interface") if isinstance(manifest.get("interface"), dict) else {}
        author = manifest.get("author")
        author = author.get("name") if isinstance(author, dict) else author
        name = title or look.get("displayName") or manifest.get("name") or folder.name
        apps = [{"id": app_id, "how": "own"}]
        bundle = {"kind": "plugin", "name": f"{name} plugin"}
        part_lock = f"Part of the {name} plugin: remove or switch off the plugin instead"
        before = len(self.placements)
        for pattern in ("skills/*/SKILL.md", "skills/*/*/SKILL.md", "*/skills/*/SKILL.md"):
            for doc in sorted(folder.glob(pattern)):
                self.skill(doc.parent, apps=apps, project=project, bundle=bundle, lock=part_lock, via=f"Comes with the {name} plugin", source=author)
        for filename in (".mcp.json", "mcp.json", "mcp_config.json"):
            data = self._json(folder / filename) if (folder / filename).exists() else {}
            for server, entry in table(table(data).get("mcpServers", data)).items():
                if isinstance(entry, dict) and (entry.get("command") or entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl")):
                    self.mcp(server, entry, folder / filename, ["mcpServers"], apps=apps, project=project, bundle=bundle, lock=part_lock,
                             via=f"Comes with the {name} plugin")
        self.documents("agent", folder / "agents", apps=apps, project=project, bundle=bundle, lock=part_lock)
        self.documents("command", folder / "commands", apps=apps, project=project, bundle=bundle, lock=part_lock)
        parts = self.placements[before:]
        for part in parts:
            part["of"] = plugin_id
            part["enabled"] = enabled and part["enabled"]          # one of its servers can be switched off by itself
            if unsure:
                part["unsure"] = True                        # nobody can tell whether it is on, so nothing of it is started by itself
            if part["status"] == "ok" and not part["enabled"]:
                part["status"] = "off"
        counts: dict[str, int] = defaultdict(int)
        for part in parts:
            counts[part["kind"]] += 1
        self.put("plugin", str(name), folder, apps=apps, desc=about(manifest.get("description") or look.get("shortDescription")), project=project,
                 part=plugin_id, lock=lock or guard.lock_reason(plugin_id), status="ok" if enabled else "off", enabled=enabled, via=via + (". Whether it is switched on could not be read" if unsure else ""),
                 source=look.get("developerName") or author, url=manifest.get("homepage") if str(manifest.get("homepage", "")).startswith("https://") else None,
                 version=version or manifest.get("version"), added=added or iso(born(folder.lstat())),
                 plugin=plugin_id, plugin_scope=scope, plugin_ref=ref, includes=dict(counts), **({"unsure": True} if unsure else {}),
                 toggle=None if unsure else "settings" if scope == "synced" and app_id == "claude-code" else "cli" if BY_ID[app_id].plugin_cli and not lock else None)

    def claude_plugins(self) -> None:
        settings = self._json(P.expand(".claude/settings.json"))
        on = table(table(settings).get("enabledPlugins"))
        records = self._json(P.expand(".claude/plugins/installed_plugins.json"))
        for plugin_id, installs in table(table(records).get("plugins")).items():
            for record in map(table, installs if isinstance(installs, list) else [installs]):
                folder, project = Path(str(record.get("installPath") or "/nonexistent")), record.get("projectPath")
                state, unsure = on, str(P.expand(".claude/settings.json")) in self.unread
                if project and asks_first(project):          # nothing is read there before somebody asks for it. Until then nobody knows whether it is on
                    said = self.switches.get(f"{project}\n{plugin_id}")
                    state, unsure = {plugin_id: said is not False}, said is None
                elif project:
                    state, unsure = {}, False
                    for name in ("settings.json", "settings.local.json"):
                        if _only_in_cloud(Path(project) / ".claude" / name):          # reading it would download it
                            unsure = True
                            continue
                        data = self._json(Path(project) / ".claude" / name)
                        state |= table(table(data).get("enabledPlugins"))
                        if str(Path(project) / ".claude" / name) in self.unread:
                            state, unsure = {}, True
                        elif plugin_id in table(table(data).get("enabledPlugins")):
                            unsure = False                   # the last one that says something counts
                if folder.is_dir():
                    self.plugin(folder, "claude-code", plugin_id, enabled=state.get(plugin_id, not project) is True, project=project, unsure=unsure,
                                scope=record.get("scope", "user"), version=record.get("version"), added=str(record.get("installedAt", ""))[:10] or None,
                                via=f"Claude Code plugin from the {plugin_id.partition('@')[2]} marketplace")
        for meta in sorted(P.expand(".claude/plugins/synced").glob("*/*.meta.json")):
            folder = Path(str(meta)[:-len(".meta.json")])
            if folder.is_dir() and not Path(f"{folder}~g2").exists():
                name = table(self._json(folder / ".claude-plugin/plugin.json")).get("name", folder.name)
                self.plugin(folder, "claude-code", f"{name}@synced", enabled=on.get(f"{name}@synced") is not False, scope="synced", unsure=str(P.expand(".claude/settings.json")) in self.unread,
                            lock="Synced from your Claude account: remove it on claude.ai, or it comes back", via="Synced from your Claude account")
        for folder in sorted(P.expand(f"{SUPPORT}/Claude/local-agent-mode-sessions").glob("*/*/rpm/plugin_*")):
            if folder.is_dir():
                self.plugin(folder, "claude-desktop", folder.name, scope="synced", via="Synced from your Claude account",
                            lock="Synced from your Claude account: remove it on claude.ai, or it comes back")

    def codex_plugins(self) -> None:
        config = self._json(P.expand(".codex/config.toml"))
        states = table(table(config).get("plugins"))
        for base, app_id in ((".codex/plugins/cache", "codex"), ("Library/Developer/Xcode/CodingAssistant/codex/plugins/cache", "xcode")):
            for folder in _newest(P.expand(base)):
                market, plugin = folder.parts[-3], folder.parts[-2]
                plugin_id = f"{plugin}@{market}"
                lock = None
                if market in ("openai-bundled", "openai-primary-runtime"):
                    lock = "Built into ChatGPT: it comes back when the app updates"
                elif app_id == "xcode":
                    lock = "Copy kept by Xcode: remove the plugin in Codex or in your ChatGPT account"
                via = {"openai-curated-remote": "Installed from your ChatGPT account’s plugin list"}.get(market, f"Codex plugin from the {market} marketplace")
                state = states.get(plugin_id)
                self.plugin(folder, app_id, plugin_id, enabled=not (isinstance(state, dict) and state.get("enabled") is False), lock=lock, unsure=str(P.expand(".codex/config.toml")) in self.unread,
                            via="Ships with ChatGPT" if lock and app_id == "codex" else via, version=folder.name)

    def other_plugins(self) -> None:
        for folder in _newest(P.expand(".cursor/plugins/cache")):
            self.plugin(folder, "cursor", f"{folder.parts[-2]}@{folder.parts[-3]}", via="Installed inside Grok Build",
                        lock="Grok Build has no outside way to uninstall it: open Grok Build, then Customize, Plugins, Edit")
        for folder in _entries(P.expand(".gemini/config/plugins")):
            if folder.is_dir():
                self.plugin(folder, "antigravity", folder.name, via="Antigravity plugin")
        for folder in _entries(P.expand(".grok/installed-plugins")):
            if folder.is_dir():
                self.plugin(folder, "grok", folder.name, via="Grok plugin")
        data = self._json(P.expand(".config/opencode/opencode.json"))
        for ref in rows(table(data).get("plugin")):
            ref = ref[0] if isinstance(ref, list) and ref else ref
            if isinstance(ref, str):
                name = "Hindsight coding agents" if "hindsight" in ref else os.path.basename(ref.rstrip("/"))
                self.put("plugin", name, P.expand(".config/opencode/opencode.json"), apps=[{"id": "opencode", "how": "own"}], part=ref,
                         runs=VAULT.scrub(ref), via="Listed in opencode.json", lock=guard.lock_reason(ref) or "Edit opencode.json to change it", plugin=ref)

    # -------------------------------------------------------- extensions, connectors, Docker
    def extensions(self, app: App) -> None:
        root = P.expand(app.extensions or "")
        data = self._json(root / "extensions.json") if (root / "extensions.json").exists() else []
        prefix = {"vscode": "vscode-ext", "cursor": "cursor-ext", "antigravity": "antigravity-ext"}.get(app.id, "ext")
        for entry in data if isinstance(data, list) else []:
            ext = str(entry.get("identifier", {}).get("id", ""))
            folder = root / (entry.get("relativeLocation") or os.path.basename(str((entry.get("location") or {}).get("path", ""))))
            if not ext or not folder.is_dir():
                continue
            package, words = table(self._json(folder / "package.json")), table(self._json(folder / "package.nls.json"))
            meta = entry.get("metadata") or {}

            def label(value: Any) -> str:
                match = re.match(r"^%(.+)%$", str(value or ""))
                found = words.get(match.group(1), "") if match else value
                return str((found.get("message") if isinstance(found, dict) else found) or "")

            policy = guard.policy(f"{prefix}:{ext.lower()}", ext, prefix, None, {"pinned": meta["pinned"]} if isinstance(meta.get("pinned"), bool) else {})          # when the editor does not say, a pin it had counts
            self.put("extension", label(package.get("displayName")) or ext, folder, apps=[{"id": app.id, "how": "own"}], desc=label(package.get("description")),
                     part=ext, extension=ext, version=entry.get("version"), source=meta.get("publisherDisplayName") or ext.split(".")[0],
                     added=iso((meta.get("installedTimestamp") or 0) / 1000), via=f"Extension installed in {app.name}", policy=policy,
                     lock=guard.lock_reason(ext, policy_name=policy))

    def connectors(self) -> None:
        """The account's current connectors, asked for by the store. ~/.claude.json only has a history of past ones."""
        words = {"ok": "", "sign-in": "Needs you to sign in again on claude.ai.", "failed": "In your account, but it did not answer when last checked."}
        for entry in self.live_connectors:
            self.put("connector", entry["name"], P.expand(".claude.json"), apps=[{"id": "claude-code", "how": "own"}, {"id": "claude-desktop", "how": "own"}],
                     part=entry["name"], via="Connected in your Claude account", url="https://claude.ai/customize/connectors", runs=safe_url(entry["url"]),
                     desc=words[entry["state"]], lock="Lives in your Claude account: manage it on claude.ai")

    # -------------------------------------------------------- run everything
    def user_scope(self) -> None:
        seen: set[str] = set()
        for app in APPS:
            for rel in app.skills:
                if app.id == "perplexity":     # its own skills, stored as name-<hash>
                    for folder in _entries(P.expand(rel)):
                        if (folder / "SKILL.md").exists():
                            self.skill(folder, name=re.sub(r"-[0-9a-f]{40,}$", "", folder.name), apps=[{"id": app.id, "how": "own"}],
                                       bundle={"kind": "app", "name": "Ships with Perplexity"}, via="Ships with Perplexity",
                                       lock="Built in: it comes back when the app updates")
                elif rel not in seen:
                    seen.add(rel)
                    self.skill_folder(P.expand(rel), apps=readers(rel, project=False))
            ships = {"kind": "app", "name": f"Ships with {app.name}"}
            for pattern in app.builtin_skills:
                for folder in sorted(glob.glob(str(P.expand(pattern)))):
                    if os.path.exists(f"{folder}/SKILL.md"):
                        self.skill(Path(folder), apps=[{"id": app.id, "how": "own"}], bundle=ships, via=f"Ships with {app.name}",
                                   lock="Built in: it comes back when the app updates")
            for file in ([app.mcp] if app.mcp else []) + list(app.extra.get("more_mcp", ())):
                self.mcp_file(P.expand(file.path), file.key, apps=mcp_readers(file.path, project=False))
            for kind, folders in (("agent", app.agents), ("command", app.commands), ("rule", app.rules)):
                for rel in folders:
                    self.documents(kind, P.expand(rel), apps=[{"id": app.id, "how": "own"}])
            for pattern in app.hooks:
                for path in sorted(glob.glob(str(P.expand(pattern)))):
                    self.hook_file(Path(path), apps=[{"id": app.id, "how": "own"}])
            if app.extensions:
                self.extensions(app)
        for pattern in (".grok/agent-host-daemon/cursor_agent_stores/*/files/skills", f"{SUPPORT}/Cursor/AgentStores/cursor_agent_stores/*/files/skills"):
            for folder in glob.glob(str(P.expand(pattern))):
                self.skill_folder(Path(folder), apps=[{"id": "cursor", "how": "own"}], lock="Working copy kept by Grok Build",
                                  bundle={"kind": "app", "name": "Grok Build’s own copy"}, via="Copied by Grok Build")
        data = self._json(P.expand(".claude.json"))
        for project, value in table(table(data).get("projects")).items():
            for name, entry in table(table(value).get("mcpServers")).items():
                if isinstance(entry, dict):
                    self.mcp(name, entry, P.expand(".claude.json"), ["projects", project, "mcpServers"], apps=[{"id": "claude-code", "how": "own"}],
                             project=project, via="Added for one project, in ~/.claude.json")
        registry = read_text(P.expand(".docker/mcp/registry.yaml")) or ""
        for name in re.findall(r"(?m)^  ([\w-]+):", registry):
            self.put("mcp", name, P.expand(".docker/mcp/registry.yaml"), apps=[], part=name, via="Docker MCP Toolkit",
                     bundle={"kind": "app", "name": "Docker MCP Toolkit"}, lock="Manage it in Docker Desktop, under MCP Toolkit")

    def project_scope(self) -> None:
        folders = {f for app in APPS for f in app.project_skills}
        found = _walk_projects(self.older) if self.known is None else [(Path(p["path"]), p["archived"]) for p in self.known]
        for path, archived in found:
            text = str(path)
            before = len(self.placements)
            for rel in sorted(folders):
                self.skill_folder(path / rel, apps=readers(rel, project=True), project=text)
            done: set[str] = set()
            for app in APPS:
                file = app.project_mcp
                if file and file.path not in done:
                    done.add(file.path)
                    self.mcp_file(path / file.path, file.key, apps=mcp_readers(file.path, project=True), project=text)
                for kind, own in (("agent", app.agents), ("command", app.commands), ("rule", app.rules)):
                    for rel in own:
                        if not rel.startswith((".config", ".copilot", ".gemini/config")):
                            self.documents(kind, path / rel, apps=[{"id": app.id, "how": "own"}], project=text)
                for rel in app.hooks:
                    if "*" not in rel and not rel.startswith(".gemini/config"):
                        self.hook_file(path / rel, apps=[{"id": app.id, "how": "own"}], project=text)
            has_items = len(self.placements) > before
            if has_items or not archived:
                self.projects[text] = {"path": text, "name": str(path.name), "archived": archived, "git": (path / ".git").exists(), "found": has_items}

    def run(self) -> "Scan":
        if not self.older:
            self.user_scope()
            self.claude_plugins()
            self.codex_plugins()
            self.other_plugins()
            self.connectors()
        self.project_scope()
        if not self.older:
            tell_apart(self.placements)
        exposure(self.placements)
        for placement in self.placements:
            project = placement["project"]
            if project and project not in self.projects:
                older = _opt_in(project)
                self.projects[project] = {"path": project, "name": os.path.basename(project), "archived": not older and not os.path.isdir(project),
                                          "git": not older and os.path.exists(f"{project}/.git"), "found": True, **({"older": True} if older else {})}
        self.closed = set(_CLOSED)
        self.warnings += [f"{P.tilde(folder)} could not be opened, so what was in it before is still shown" for folder in sorted(self.closed)]
        return self


def plugin_is_on(p: dict[str, Any]) -> bool | None:
    """Whether the plugin that a server belongs to is switched on right now. The list can be hours old. None when that can't be read."""
    app, places = p["apps"][0]["id"], []
    if app in ("codex", "xcode"):
        places, key = [P.expand(".codex/config.toml")], "plugins"
    elif app == "claude-code":
        places, key = [Path(p["project"]) / ".claude" / n for n in ("settings.json", "settings.local.json")] if p["project"] else [P.expand(".claude/settings.json")], "enabledPlugins"
    on = not p["project"]
    if any(_only_in_cloud(place) for place in places):       # reading it would download it
        return None
    for place in places:
        try:
            said = table(table(load(place)).get(key)).get(p["of"]) if place.exists() else None
        except ConfigError:
            return None
        said = said.get("enabled") if isinstance(said, dict) else said
        on = said if isinstance(said, bool) else on
    return on if places else p["enabled"]


def asks_first(project: str) -> bool:
    """Whether nothing in this project is read before the person asks for the older folders. On Ubuntu that is only Downloads."""
    return inside(project, P.home / "Downloads") if system.LINUX else _opt_in(project)


def _only_in_cloud(path: Path) -> bool:
    """From the top down, because looking inside a folder that is only in iCloud downloads it."""
    return any(is_dataless(p) for p in (*reversed(path.parents), path) if inside(p, P.home))


def _as_recorded(folder: str, record: dict[str, Any]) -> bool:
    """Whether a skill is exactly what the list says was installed. The skills CLI can also put one straight into an app's folder."""
    from .updates import tree_hash
    try:
        return bool(record.get("skillFolderHash")) and tree_hash(folder) == record["skillFolderHash"]
    except OSError:
        return False


def _opt_in(project: str) -> bool:
    """Whether it is in one of the folders that are only looked in when the person asks, because that can download from iCloud."""
    from .projects import older_places
    return any(inside(project, P.home / name) for name in older_places())


def starts(info: dict[str, Any]) -> str:
    """What a server starts, or the address it is at. With both, the program is what would start. `info` is what `public_mcp` gives."""
    return " ".join([info["command"] or "", *info["args"]]).strip() if info["transport"] == "stdio" else info["url"] or ""


def tell_apart(placements: list[dict[str, Any]], more: list[dict[str, Any]] | None = None) -> None:
    """Copies of a skill with the same text and the same file sizes can still differ inside. Read those files, once for every version of a copy.
    `more` are copies in the older folders, to compare with the others: those are marked the same way they were."""
    for p in placements if more else ():
        p["hash"] = p.get("plain") or p.get("hash")
    placements = [*placements, *(more or ())]
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for p in placements:
        if p["kind"] == "skill" and p.get("hash") and not p.get("link") and (p.get("files") or 0) > 1:
            groups[(p["name"].lower(), p["hash"])].append(p)
    store, kept, now = P.state / "skill-contents.json", {}, {}
    try:
        kept = table(json.loads(store.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        pass
    for group in groups.values():
        if len(group) < 2:
            continue
        found = []
        for p in group:
            files = sorted(f for f in Path(p["path"]).rglob("*") if f.name != ".DS_Store" and (f.is_symlink() or f.is_file()))
            try:
                stamp = digest(*((f.relative_to(p["path"]), (s := f.lstat()).st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode & 0o111) for f in files)) if len(files) <= 2000 and not any(is_dataless(f) for f in files) else None
                now[p["path"]] = kept[p["path"]] if stamp and table(kept).get(p["path"], [None])[0] == stamp else [stamp, _contents(Path(p["path"]), files) if stamp else None]
            except OSError:
                now[p["path"]] = [None, None]
            found.append(now[p["path"]][1])
        if len(set(found)) > 1 or None in found:          # what could not be read whole is never called the same as another copy
            for p, inside_it in zip(group, found):
                p["plain"], p["hash"] = p["hash"], digest(p["hash"], inside_it or p["path"])          # `plain` for comparing with an earlier scan, where the other copy may not have been there
    if now != kept:
        private_dir(P.state)
        write_private(store, json.dumps(now))


def _contents(folder: Path, files: list[Path]) -> str:
    whole = hashlib.sha256()
    for f in files:
        data = os.readlink(f).encode() if f.is_symlink() else None
        whole.update(f"{f.relative_to(folder)}\0{'link' if data is not None else bool(f.stat().st_mode & 0o111)}\0".encode(errors="surrogateescape"))
        with open(f, "rb") if data is None else io.BytesIO(data) as handle:
            while part := handle.read(1 << 20):
                whole.update(hashlib.sha256(part).digest())
    return whole.hexdigest()


def what_runs(entry: dict[str, Any]) -> dict[str, Any]:
    """What decides how a server behaves, to tell whether two looks at it were about the same settings."""
    return {"runs": starts(public_mcp(entry)), "cwd": str(entry["cwd"]) if entry.get("cwd") else None, "exact": _exact(entry)}


def _exact(entry: dict[str, Any]) -> str:
    """The same for two servers that are set up in exactly the same way, keys included. It says nothing about the keys themselves."""
    return keys.Keys.name(json.dumps({k: v for k, v in canonical(entry).items() if k != "enabled"}, sort_keys=True, default=str))


# ---------------------------------------------------------------- small readers
_CLOSED: set[str] = set()                                # there is one scan at a time


def _closed(error: OSError) -> None:
    if not isinstance(error, (FileNotFoundError, NotADirectoryError)):
        _CLOSED.add(str(error.filename))


def _entries(root: Path) -> list[Path]:
    try:
        return sorted(root.iterdir(), key=lambda p: p.name.lower())
    except OSError as error:
        _closed(error)
        return []


def _newest(cache: Path) -> list[Path]:
    """market/plugin/version folders, newest version only."""
    out = []
    for plugin in sorted(cache.glob("*/*")):
        versions = [v for v in _entries(plugin) if v.is_dir() and not v.is_symlink() and not v.name.startswith(".")]
        if versions:
            out.append(max(versions, key=lambda v: v.stat().st_mtime))
    return out


def _first_line(text: str | None) -> str:
    body = re.sub(r"^\ufeff?---\s*\n.*?\n---", "", text or "", flags=re.S)
    return next((line.strip("# ").strip() for line in body.splitlines() if line.strip("#- \t")), "")[:200]


def hook_commands(node: Any, event: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(node, dict):
        if isinstance(node.get("command"), str):
            yield event, node["command"]
        for key, value in node.items():
            if isinstance(value, (dict, list)):
                yield from hook_commands(value, event if key == "hooks" else key)
    elif isinstance(node, list):
        for value in node:
            yield from hook_commands(value, event)


def _hook_name(command: str) -> str:
    command = command[:2000]
    command = re.sub(r"""^(?:\s*(?:env\s+)?[A-Za-z_]\w*=(?:"(?:[^"\\]|\\.)*"|'[^']*'|\$\((?:"(?:[^"\\]|\\.)*"|'[^']*'|[^()"']|\([^()]*\))*\)|[^\s"'])*\s+)+""", "", command)          # what is set in front of it can be a password, and is not its name
    command = hide_words(command)
    for word, name in (("hindsight", "Hindsight"), ("codegraph", "CodeGraph"), ("aws agent-toolkit", "AWS Agent Toolkit"), ("gitnexus", "GitNexus")):
        if word in command.lower():
            return name
    scripts = re.findall(r"([\w.-]+)\.(?:sh|js|mjs|cjs|ts|py|rb|zsh)\b", command)
    if scripts:
        return scripts[-1]
    name = os.path.basename(command.split()[0].strip("\"'")) if command.split() else ""
    return "small script" if name in ("case", "if", "for", "while", "[", "[[", "{", "(") else name if re.match(r"\w", name) else "hook"


def _walk_projects(older: bool) -> list[tuple[Path, bool]]:
    """Folders that hold AI settings, plus every top-level folder of the project folders that the rules name."""
    jobs, top = [], 1 if _everywhere() else 0               # a folder right in the home folder can be a project itself then
    for name, max_depth, old in _roots():
        if old == older:
            root = P.home / name
            jobs.append((root, top, top, old))
            jobs += [(Path(e), top + 1, max_depth, old) for e in _folders(root)]
    with ThreadPoolExecutor(8) as pool:
        return [hit for hits in pool.map(lambda job: _walk(*job), jobs) for hit in hits]


def _folders(folder: Path) -> list[str]:
    """Child folders worth looking in: no links, dot-folders, dependencies or app bundles."""
    out = []
    try:
        entries = list(os.scandir(folder))
    except OSError as error:
        _closed(error)
        return out
    for entry in entries:
        name = entry.name
        try:
            if entry.is_dir(follow_symlinks=False) and not is_dataless(entry.path) and not name.startswith(".") and name not in PRUNE \
                    and not name.endswith((".app", ".photoslibrary", ".xcodeproj", ".bundle", ".framework")):
                out.append(entry.path)
        except OSError:
            continue
    return sorted(out)


def _walk(root: Path, depth: int, max_depth: int, old: bool) -> list[tuple[Path, bool]]:
    hits, stack, everywhere = [], [(root, depth)], _everywhere()
    while stack:
        folder, depth = stack.pop()
        try:
            names = set(os.listdir(folder))
        except OSError as error:
            _closed(error)
            continue
        if depth and (names & MARKERS or (depth == 1 and not old and not everywhere) or (".git" in names and not old)):
            relative = str(folder)[len(str(P.home)) + 1:]
            hits.append((folder, old or any(ARCHIVE.search(part) for part in relative.split("/"))))
        if depth < max_depth:
            stack += [(Path(path), depth + 1) for path in reversed(_folders(folder))]
    return hits


def app_list() -> list[dict[str, Any]]:
    out = []
    for app in APPS:
        out.append({
            "id": app.id, "name": app.name, "installed": installed(app), "reload": app.reload,
            "skills": f"~/{app.skills[0]}" if app.skills and not app.extra.get("no_deploy") else None,
            "projectSkills": app.project_skills[0] if app.project_skills else None,
            "mcp": f"~/{app.mcp.path}" if app.mcp else None, "projectMcp": app.project_mcp.path if app.project_mcp else None,
            "transports": list(app.transports), "extensions": bool(app.extensions), "plugins": app.plugin_cli,
        })
    return out


__all__ = ["Scan", "app_list", "digest", "front_matter", "inside", "json"]
