"""Everything that changes the Mac: plan first, show the plan, run it once confirmed, keep what is needed to undo it.

A plan is a list of small steps ("ops"). Each step that can be reversed returns its own reverse step, which is saved with
the activity entry. The browser never sends paths or commands: it names items by id, and this module looks them up.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import errno
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import subprocess
import threading
import time
from typing import Any, Callable, Iterator
from urllib.parse import quote
from urllib.request import Request, urlopen

from . import __version__, changes, checkup, clitools, compare, diskspace, guard, keys, mcp_test, points, project_update, projects, repair, safe_updates, scan_ai, scan_tools, selfupdate, system, updates, vet
from .apps import BY_ID, App, canonical, has_private_values, installed, native, public_mcp, which
from .configio import ConfigError, edited, get_entry, load, loads, read_raw, write_atomic
from .paths import SPARE, Busy, NoLock, P, inside, is_dataless, only_one, private_dir, read_text, spare
from .redact import VAULT, about, table
from .safety import package
from .scan_ai import front_matter
from .setups import resolve
from .snapshot import Store, server_stamp

if system.LINUX:
    from . import linuxapps as macapps
else:
    from . import macapps  # type: ignore[no-redef]


class ActionError(Exception):
    """A reason, in plain words, why something can't be done."""


NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
SKILL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
PACKAGE = {
    "brew": re.compile(r"^[a-z0-9][a-z0-9@+._-]*(/[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9@+._-]*)?$"),
    "cask": re.compile(r"^[a-z0-9][a-z0-9@+._-]*(/[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9@+._-]*)?$"),
    "npm": re.compile(r"^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*(@[A-Za-z0-9][A-Za-z0-9._+-]*)?$"),
    "uv": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9,._-]+\])?(==[A-Za-z0-9._+!-]+)?$"),
    "cargo": re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$"),
    "dotnet": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$"),
}
PACKAGE |= {"pnpm": PACKAGE["npm"], "bun": PACKAGE["npm"], "pipx": PACKAGE["uv"], "apt": re.compile(r"^[a-z0-9][a-z0-9+.-]+$"), "snap": re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$"),
            "flatpak": re.compile(r"^[A-Za-z_][\w-]*(\.[\w-]+){2,}$")}
LOWERCASE = ("brew", "cask", "npm", "pnpm", "bun", "apt", "snap")          # their names never have capitals
UBUNTU = ("apt", "snap", "flatpak", "appimage")          # these have steps of their own, because they need a password or care
INSTALL: dict[str, list[str]] = {
    "brew": ["brew", "install", "--formula"], "cask": ["brew", "install", "--cask"], "npm": ["npm", "install", "-g"], "pnpm": ["pnpm", "add", "-g"],
    "bun": ["bun", "add", "-g"], "uv": ["uv", "tool", "install"], "pipx": ["pipx", "install"], "cargo": ["cargo", "install", "--locked"],
    "dotnet": ["dotnet", "tool", "install", "-g"], "apt": ["pkexec", "/usr/bin/apt-get", "install"], "snap": ["pkexec", "/usr/bin/snap", "install"],
    "flatpak": ["flatpak", "install", "-y", "--noninteractive", "flathub"],
}
UNINSTALL: dict[str, list[str]] = {
    # --force takes older versions that an update left behind too. Homebrew still refuses if another package needs it.
    "brew": ["brew", "uninstall", "--force", "--formula"], "cask": ["brew", "uninstall", "--cask"], "npm": ["npm", "uninstall", "-g"], "pnpm": ["pnpm", "remove", "-g"],
    "bun": ["bun", "remove", "-g"], "uv": ["uv", "tool", "uninstall"], "pipx": ["pipx", "uninstall"], "cargo": ["cargo", "uninstall"],
    "dotnet": ["dotnet", "tool", "uninstall", "-g"], "apt": ["pkexec", "/usr/bin/apt-get", "remove"], "snap": ["pkexec", "/usr/bin/snap", "remove"],
    "flatpak": ["flatpak", "uninstall", "-y", "--noninteractive"],
}
GROUP_OF = {"brew": "brew", "cask": "brew", "npm": "node", "pnpm": "node", "bun": "node", "uv": "python", "pipx": "python", "cargo": "tool", "dotnet": "tool", "cli": "tool", "apt": "apt", "snap": "macapp", "flatpak": "macapp"}


def show(path: str | Path) -> str:
    return P.tilde(path)


def _starts_in(server: dict[str, Any], folder: str) -> bool:
    """Whether a server or hook starts something that is in this folder."""
    told = server.get("mcp") or {}
    return any(f"{place}/" in str(word) for word in (told.get("command"), *(told.get("args") or ()), server.get("runs")) for place in (folder, show(folder)))


def join(words: list[str]) -> str:
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1] if words else ""


def _part(key: str, *ops: dict[str, Any]) -> list[dict[str, Any]]:
    """Steps that only make sense together: when one of several fails, the rest is skipped and what was done goes back."""
    return [{**op, "part": key} for op in ops]


def _mark(path: str | Path) -> list[int]:
    """Which file or folder this is, to notice when another one has taken its place. For a file its size and time are part of that, because a number can be used again."""
    info, made = os.lstat(path), system.birth(path)
    return [info.st_dev, info.st_ino, *([info.st_size, info.st_mtime_ns] if stat.S_ISREG(info.st_mode) else []), *([made] if made else [])]


def _is(path: str | Path, mark: list[int]) -> bool:
    """Whether this is still that file or folder. The disk itself can get another number after a restart, so that does not count."""
    return os.path.lexists(path) and _mark(path)[1:len(mark)] == mark[1:]


def _files_in(path: Path, every: bool = False) -> Iterator[tuple[str, Path]]:
    """Every file and link of an item, by its name inside it. `every` also has what a copy of a skill leaves out."""
    if path.is_symlink() or not path.is_dir():
        yield "", path
        return
    for folder, folders, names in os.walk(path):
        folders[:] = sorted(f for f in folders if every or f != ".git")
        for name in sorted([*names, *(f for f in folders if os.path.islink(os.path.join(folder, f)))]):
            if every or name != ".DS_Store":
                yield os.path.relpath(os.path.join(folder, name), path), Path(folder, name)


def _shape(path: str | Path) -> str:
    """How the files of an item are right now, by size and time, to notice an edit in any of them."""
    rows = []
    for rel, file in _files_in(Path(path)):
        info = os.lstat(file)
        rows.append([rel, os.readlink(file)] if stat.S_ISLNK(info.st_mode) else [rel, info.st_size, info.st_mtime_ns])
    return hashlib.sha256(json.dumps(sorted(rows)).encode()).hexdigest()


def _contents(path: str | Path, every: bool = False) -> str:
    """The same by what is in them, to be sure that what gets installed is what was looked at."""
    rows = []
    for rel, file in _files_in(Path(path), every):
        info = os.lstat(file)
        rows.append([rel, "link", os.readlink(file)] if stat.S_ISLNK(info.st_mode) else [rel, bool(info.st_mode & 0o100), hashlib.sha256(file.read_bytes()).hexdigest() if stat.S_ISREG(info.st_mode) else "no file"])
    return hashlib.sha256(json.dumps(sorted(rows)).encode()).hexdigest()


def _sign(path: Path) -> list[Any] | None:
    try:
        info = os.lstat(path)
    except OSError:
        return None
    return [os.readlink(path)] if stat.S_ISLNK(info.st_mode) else [info.st_size, info.st_mtime_ns]


def _print(entry: Any) -> str | None:
    """A fingerprint of a settings entry, to notice when it changed."""
    return None if entry is None else hashlib.sha256(json.dumps(entry, sort_keys=True, default=str).encode()).hexdigest()


class Plan:
    def __init__(self, title: str, *, refresh: tuple[str, ...] = ("ai",), only: set[str] | None = None) -> None:
        self.id = secrets.token_urlsafe(12)
        self.title, self.refresh, self.only = title, refresh, only
        self.steps: list[str] = []
        self.warnings: list[str] = []
        self.commands: list[str] = []
        self.ops: list[dict[str, Any]] = []
        self.undo = "full"                # full, reinstall, older, some or none
        self.projects: set[str] = set()   # project folders this touches
        self.expect: dict[str, tuple[str, str | None]] = {}      # placement id: (name, version it must no longer have, or None if it must be gone)
        self.aims: dict[str, str | None] = {}                    # placement id: the version the steps promise
        self.type_name: str | None = None
        self.option: dict[str, Any] | None = None                 # one choice offered next to the steps
        self.report: list[dict[str, Any]] = []                    # what a look at it found, before it is installed
        self.point: tuple[str, set[str]] | None = None           # a restore point, and which of its differences should be gone
        self.after: list[str] = []
        self.undoes: str | None = None
        self.left: str | None = None                             # for an Undo: a fingerprint of what there was to put back when the steps were shown
        self.skipped: list[dict[str, str]] = []                  # what an "update everything" leaves out, and why
        self.retest: tuple[str, Callable[[str], dict[str, Any]]] | None = None      # a server to test once this is done
        self.cleared: tuple[Any, list[dict[str, Any]]] | None = None                 # what the disk space page measures again
        self.restart: str | None = None                          # the version the panel starts as when this is done
        self.told: dict[str, Any] = {}                           # what a step wants to say at the end: {"text", "good"}
        self.notes: list[str] = []                               # what went less well in a step that did finish
        self.stop: threading.Event | None = None                 # set to stop it halfway, for steps that allow it
        self.created = time.time()

    def add(self, step: str, *ops: dict[str, Any]) -> None:
        self.steps.append(step)
        self.ops += ops

    def command(self, argv: list[str], **more: Any) -> dict[str, Any]:
        self.commands.append(" ".join(a if re.fullmatch(r"[\w@%+=:,./\[\]-]+", a) else json.dumps(a, ensure_ascii=False) for a in argv))
        return {"op": "run", "argv": argv, "notes": self.notes, **more}

    def warn(self, text: str) -> None:
        if text not in self.warnings:
            self.warnings.append(text)

    def absorb(self, other: "Plan", *, soft: bool = False) -> None:
        """Take in another plan's steps, to confirm several things at once."""
        self.undo = other.undo if not self.steps or self.undo == other.undo else "some"
        self.steps += other.steps
        for op in other.ops:                                 # what a step finds out has to be said at the end of this plan
            if op.get("notes") is other.notes:
                op["notes"] = self.notes
        self.ops += [{**op, "soft": True} for op in other.ops] if soft else other.ops
        self.commands += other.commands
        self.refresh = tuple(dict.fromkeys((*self.refresh, *other.refresh)))
        self.only = {*(self.only or ()), *(other.only or ())} or None
        self.projects |= other.projects
        self.expect |= other.expect
        self.aims |= other.aims
        self.type_name = self.type_name or other.type_name
        for text in other.warnings:
            self.warn(text)
        self.after += [a for a in other.after if a not in self.after]

    def public(self) -> dict[str, Any]:
        return VAULT.scrub_data({"id": self.id, "title": self.title, "steps": self.steps, "warnings": self.warnings, "commands": self.commands,
                                 "undo": self.undo, "typeName": self.type_name, "after": self.after, "report": self.report, "option": self.option, "skipped": self.skipped})


# ==================================================================== planning
class Planner:
    def __init__(self, store: Store, activity: "Activity") -> None:
        self.store, self.activity = store, activity
        self.disk = diskspace.Disk(store, activity)
        self.care = projects.Care()
        self.staging: dict[str, dict[str, Any]] = {}
        self.looked: dict[str, tuple[float, str | None]] = {}          # placement id: when its newest version was looked up again, and what that was

    def make(self, request: dict[str, Any]) -> Plan:
        kinds: dict[str, Callable[[dict[str, Any]], Plan]] = {
            "remove": self.remove, "deploy": self.deploy, "toggle": self.toggle, "add_mcp": self.add_mcp, "install_skills": self.install_skills,
            "install_package": self.install_package, "install_plugin": self.install_plugin, "undo": self.undo, "update": self.update, "align": self.align,
            "apply_setup": self.apply_setup, "pin": self.pin, "protect": self.protect, "restore": self.restore, "update_pip": self.update_pip, "clear_npx": self.clear_npx, "checkup": self.checkup,
            "self_update": self.self_update, "update_all": self.update_all, "repair": self.repair, "clear_space": self.clear_space,
            "project_update": self.project_update, "project_use": self.project_use, "project_drop": self.project_drop,
        }
        make = kinds.get(str(request.get("action")))
        if not make:
            raise ActionError("Unknown action")
        plan = make(request)
        if not plan.ops:
            raise ActionError(plan.warnings[0] if plan.warnings else "There is nothing to do")
        self._bind(plan)
        return plan

    def _bind(self, plan: Plan) -> None:
        """Write down what each step is about, as it is while the person looks at the steps. A step that finds something else later on stops."""
        seen: set[tuple[Any, ...]] = set()                  # what an earlier step of this plan changes is only looked at once
        for op in plan.ops:
            kind = op["op"]
            if kind in ("origin", "forget"):                 # these name a skill but only change the panel's own list
                continue
            if kind in ("config", "claude_mcp"):
                at = (op["file"], *op["keys"], op["name"])
                op["leads"] = os.path.realpath(op["file"])
                if at not in seen and "seen" not in op and not op.get("late"):
                    try:
                        op["seen"] = _print(get_entry(load(op["file"]), op["keys"], op["name"]))
                    except ConfigError:
                        pass                                 # the step itself says that it can't be read
                seen.add(at)
            elif path := op.get("path"):
                try:
                    if kind == "copy" and os.path.lexists(op["src"]):          # also when it takes the place of something that goes away in the step before
                        op["holds"] = _contents(op["src"])
                    if kind in ("copy", "link", "relink", "restore", "restore_app", "restore_cli"):
                        op["into"] = os.path.realpath(os.path.dirname(path))
                except OSError as error:
                    raise ActionError(f"{show(path)} can’t be looked at ({error.strerror})") from error
                if (path,) in seen:
                    continue
                seen.add((path,))
                try:
                    if kind in ("stash", "stash_app", "stash_cli", "clear", "mode") and os.path.lexists(path):
                        op.setdefault("was", _mark(path))
                        if kind == "stash":
                            op["shape"] = _shape(path)
                    elif kind in ("sync", "settings"):
                        op["real"] = os.path.realpath(path)
                        if kind == "settings":               # what is replaced has to be what was there when the steps were shown
                            op["rest"], op["seen"] = _rest(path, op), {name: _print(_servers_at(path, op["key"]).get(name)) for name in op["set"]}
                        if kind == "sync":
                            op["was"] = (_mark(path) if os.path.isdir(path) and not os.path.islink(path) else _mark(path)[:2]) if os.path.lexists(path) else None
                            op["signs"] = {rel: _sign(_place(Path(path), rel)) for rel in [*(r["rel"] for r in op["files"]), *op["remove"]]}
                except OSError as error:
                    raise ActionError(f"{show(path)} can’t be looked at ({error.strerror})") from error

    def _placements(self, ids: Any, most: int = 200) -> list[dict[str, Any]]:
        if not isinstance(ids, list) or not ids:
            raise ActionError("Choose at least one place")
        if len(ids) > most:
            raise ActionError(f"That is more than {most} at once. Choose fewer")
        found = [self.store.find(str(i)) for i in ids]
        if None in found:
            raise ActionError("The list has changed since this page loaded. Refresh and try again")
        return found  # type: ignore[return-value]

    # -------------------------------------------------------- remove
    def remove(self, request: dict[str, Any]) -> Plan:
        chosen = self._placements(request.get("ids"))
        locked = next((p for p in chosen if p["lock"]), None)
        if locked:
            raise ActionError(f"{locked['name']} can’t be removed here. {locked['lock']}")
        names = sorted({p.get("title") or p["name"] for p in chosen})
        plan = Plan(f"Remove {names[0]}" if len(names) == 1 else f"Remove {len(names)} items")
        plan.projects = {p["project"] for p in chosen if p["project"]}
        ai = any(p["kind"] not in ("brew", "node", "python", "tool", "macapp") and p.get("manager") not in UBUNTU for p in chosen)
        handled: set[str] = set()
        going = {p["path"] for p in chosen}
        for p in chosen:
            if p["kind"] in ("skill", "agent", "command", "rule"):
                self._remove_file(plan, p, handled, going)
            elif p["kind"] == "mcp":
                self._remove_mcp(plan, p)
            elif p["kind"] == "plugin":
                self._remove_plugin(plan, p)
            elif p["kind"] == "extension":
                cli = self._extension_cli(BY_ID[p["apps"][0]["id"]])
                plan.add(f"Uninstall {p['name']} from {BY_ID[p['apps'][0]['id']].name}",
                         plan.command([cli, "--uninstall-extension", p["extension"]], undo=[cli, "--install-extension", p["extension"]]))
                plan.undo = "reinstall"
            elif p.get("manager") in UBUNTU:
                continue
            elif p["kind"] == "macapp":
                self._remove_app(plan, p, bool(request.get("data")))
            elif p["kind"] in ("brew", "node", "python", "tool"):
                self._remove_package(plan, p)
            else:
                raise ActionError(f"{p['name']} can only be viewed here")
        ubuntu = [p for p in chosen if p.get("manager") in UBUNTU]
        if ubuntu:
            self._remove_ubuntu(plan, ubuntu, bool(request.get("data")))
        if ai:                                               # also when the last thing that goes is an app
            plan.refresh = tuple(dict.fromkeys((*plan.refresh, "ai")))
        self._still_loaded(plan, chosen)
        self._restart_note(plan, chosen)
        plan.expect = {p["id"]: (p["name"], None) for p in chosen}
        if len({(p["kind"], p["name"]) for p in chosen}) > 1:
            plan.type_name = plan.type_name and "uninstall"
            for op in plan.ops:
                if op["op"] in ("run", "apt", "backup"):
                    op["soft"] = True
        return plan

    def _remove_file(self, plan: Plan, p: dict[str, Any], handled: set[str], going: set[str]) -> None:
        path = Path(p["path"])
        if not os.path.lexists(path):
            raise ActionError(f"{show(path)} is already gone. Refresh the list")
        actual = Path(os.path.realpath(path.parent)) / path.name
        if str(actual) in handled:
            return
        handled.add(str(actual))
        if actual != path:
            plan.warn(f"{show(path.parent)} is a link to {show(actual.parent)}, so this removes the shared copy.")
        elif also := {os.path.dirname(q["path"]) for q in self.store.active if q["name"] == p["name"] and q["path"] != p["path"] and q["path"] not in going and os.path.realpath(os.path.dirname(q["path"])) == str(actual.parent) and not os.path.islink(q["path"])}:
            plan.warn(f"{join([show(place) for place in sorted(also)])} {'are links' if len(also) > 1 else 'is a link'} to this folder, so the apps that read {'those' if len(also) > 1 else 'that'} lose it too.")
        _check_removable(actual)
        if actual.is_symlink():
            original = os.path.realpath(actual)
            stays = f" (the original stays at {show(original)})" if os.path.exists(original) and original not in going else ""
            plan.add(f"Remove the link {show(path)}{stays}", {"op": "stash", "path": str(actual), "was": _mark(actual)})
            return
        plan.add(f"Move {show(actual)} to the backup folder", {"op": "stash", "path": str(actual), "was": _mark(actual)})
        for other in self.store.all_skills() if p["kind"] == "skill" else []:
            link = Path(other["path"])
            real_link = str(Path(os.path.realpath(link.parent)) / link.name)
            if other.get("link") and inside(other["link"], actual) and real_link not in handled and link.is_symlink():
                handled.add(real_link)
                note = f"Remove {show(link)}, a link that would stop working"
                if other["lock"]:
                    plan.warn(f"{show(link)} points here and will stop working. {other['lock']}")
                else:
                    plan.add(note, {"op": "stash", "path": real_link, "was": _mark(real_link)})
        base = Path(p["project"]) / "skills-lock.json" if p["project"] else P.expand(".agents/.skill-lock.json")
        if p["kind"] == "skill" and base.exists() and "/.agents/skills/" in str(actual):
            try:
                if get_entry(load(base), ["skills"], p["name"]) is not None:
                    plan.add(f"Take it off the skills CLI’s list in {show(base)}",
                             {"op": "config", "file": str(base), "keys": ["skills"], "name": p["name"], "remove": True})
            except ConfigError:
                plan.warn(f"{show(base)} could not be read, so the skills CLI may still list it.")

    def _remove_mcp(self, plan: Plan, p: dict[str, Any]) -> None:
        plan.add(f"Take “{p['name']}” out of {show(p['path'])}" + (f" for {os.path.basename(p['project'])}" if p["keys"][0] == "projects" else ""),
                 {**self._mcp_op(p["path"], p["keys"], p["name"], None), "seen": _print(get_entry(self._config(p["path"]), p["keys"], p["name"]))})

    def _mcp_op(self, file: str, keys: list[str], name: str, value: dict[str, Any] | None, *, was: dict[str, Any] | None = None) -> dict[str, Any]:
        """`was` is the entry that `value` was made from. If the file has another one by the time this runs, that one stays."""
        op: dict[str, Any] = {"op": "config", "file": str(file), "keys": keys, "name": name, **({"seen": _print(was)} if was is not None else {})}
        op |= {"remove": True} if value is None else {"value": value}
        if str(file) == str(P.expand(".claude.json")) and P.real_home and which("claude"):
            op["op"] = "claude_mcp"       # Claude Code rewrites this file while it runs, so its own command makes the change
        return op

    def _remove_plugin(self, plan: Plan, p: dict[str, Any]) -> None:
        app, ref = BY_ID[p["apps"][0]["id"]], p["plugin"]
        parts = ", ".join(f"{n} {k if k != 'mcp' else 'MCP server'}{'s' if n != 1 else ''}" for k, n in p.get("includes", {}).items())
        step = f"Uninstall {p['name']} from {app.name}" + (f", with its {parts}" if parts else "")
        if app.id == "antigravity":
            plan.add(step + ": its folder moves to the backup folder", {"op": "stash", "path": p["path"], "was": _mark(p["path"])})
            return
        keep = {"op": "backup", "path": p["path"]}
        if app.id == "claude-code":
            scope = ["-s", p.get("plugin_scope") or "user"]
            run = plan.command(["claude", "plugin", "uninstall", ref, *scope, "--keep-data"], cwd=p["project"], undo=["claude", "plugin", "install", ref, *scope])
        elif app.id == "codex":
            run = plan.command(["codex", "plugin", "remove", ref], undo=["codex", "plugin", "add", ref])
            if ref.endswith("@openai-curated-remote"):
                plan.warn("It may come back if it is still switched on in your ChatGPT account.")
        elif app.id == "grok":
            run = plan.command(["grok", "plugin", "uninstall", ref])
        else:
            raise ActionError(f"{app.name} plugins can only be viewed here")
        plan.add(step, *_part(p["id"], keep, run))
        plan.undo = "reinstall" if run.get("undo") else "none"

    def _remove_cli(self, plan: Plan, p: dict[str, Any]) -> None:
        """A tool from its own installer: its commands and program folders move to the backup folder, so this can be undone completely."""
        name, known, paths = p.get("title") or p["name"], clitools.KNOWN.get(p.get("ref") or ""), clitools.files(p)
        users = next((i.get("usedBy") for i in self.store.public()["items"] if any(q["id"] == p["id"] for q in i["placements"])), None) or []
        if word := guard.protected(*(u["name"] for u in users)):
            raise ActionError(f"{word} runs on {name}, and {guard.kept(word)}")
        if service := clitools.background(p):
            raise ActionError(f"{name} is started by itself in the background ({service}), and that would break. " + (f"Its own uninstaller takes care of that. Run in Terminal: {known.uninstall}" if known and known.uninstall else "Turn that off first"))
        if wrong := next((path for path in paths if not clitools.movable(path)), None):
            raise ActionError(f"{show(wrong)} is not somewhere this panel removes things from")
        if not paths:
            raise ActionError(f"{name} is not there any more. Rescan")
        for path in paths:
            plan.add(f"Remove the link {show(path)}" if os.path.islink(path) else f"Move {show(path)} to the backup folder", {"op": "stash_cli", "path": path})
        plan.refresh, plan.only = ("tools", "ai"), {"tool", *(plan.only or set())}
        plan.type_name = p["name"]
        if users:
            plan.warn(f"{join(sorted({u['name'] for u in users}))} {'runs' if len(users) == 1 else 'run'} on this and will stop working.")
        if clitools.running(p):
            plan.warn(f"{name} is running right now. What is open keeps going until you close it.")
        if len(p["bins"]) > 1:
            plan.warn("These commands go away: " + ", ".join(p["bins"][:12]) + ("…" if len(p["bins"]) > 12 else ""))
        if known and known.data:
            plan.warn(f"Your settings and data stay: {known.data}.")
        elif not known and p.get("link") and not p.get("root"):
            plan.warn(f"Only the command goes. The program it starts stays: {show(p['link'])}.")

    def _remove_package(self, plan: Plan, p: dict[str, Any]) -> None:
        manager = p["manager"]
        if manager == "cli":
            return self._remove_cli(plan, p)
        needed = p.get("needed_by") or []
        if needed:
            raise ActionError(f"{p['name']} is needed by {join(needed[:6])}{' and others' if len(needed) > 6 else ''}. Remove those first")
        users = next((i.get("usedBy") for i in self.store.public()["items"] if any(q["id"] == p["id"] for q in i["placements"])), None) or []
        if word := guard.protected(*(u["name"] for u in users)):
            raise ActionError(f"{word} runs on {p['name']}, and {guard.kept(word)}")
        plan.refresh, plan.only = ("tools", "ai"), {GROUP_OF[manager], *(plan.only or set())}
        name, version = p.get("ref") or p["name"], p.get("version")
        again = {"npm": f"{name}@{version}", "pnpm": f"{name}@{version}", "bun": f"{name}@{version}", "uv": f"{name}=={version}", "pipx": f"{name}=={version}"}.get(manager, name)
        undo = [*INSTALL[manager], again] if version and not p.get("from_git") and not updates.unknown_address(p) else None
        if manager in ("cargo", "dotnet") and undo:
            undo += ["--version", version]
        if manager == "uv" and undo:
            undo += updates.added(p)
        uninstall_name = re.sub(r"\[.*\]$", "", name) if manager in ("uv", "pipx") else name
        plan.add(f"Uninstall {p['name']}{f' {version}' if version else ''} with {scan_tools.LABEL[manager]}",
                 plan.command([*UNINSTALL[manager], uninstall_name], undo=undo))
        plan.undo = "reinstall" if undo and plan.undo != "none" else "none"
        plan.type_name = p["name"]
        if p.get("held"):
            plan.warn(f"You pinned {p['name']} in Homebrew, so somebody wanted to keep exactly this version. Undo installs the current one.")
        if users:
            plan.warn(f"{join(sorted({u['name'] for u in users}))} {'runs' if len(users) == 1 else 'run'} on this and will stop working.")
        if manager == "brew" and (on := sorted({t["name"] for t in self.store.tools if t.get("runs_on") == p["name"]})):
            plan.warn(f"{join(on[:8])}{' and others' if len(on) > 8 else ''} {'runs' if len(on) == 1 else 'run'} on {p['name']} and will stop working.")
        if p.get("injected"):
            plan.warn(f"You added {join(p['injected'][:6])} to it. Undo puts {p['name']} back without {'that' if len(p['injected']) == 1 else 'those'}.")
        if p.get("bins"):
            plan.warn("These commands go away: " + ", ".join(p["bins"][:12]) + ("…" if len(p["bins"]) > 12 else ""))
        if manager in ("brew", "cask"):
            plan.warn("Undo installs Homebrew’s current version, which may be newer. Your settings files are kept.")
        if p.get("policy") == "PAID_PORTAL":
            plan.warn("This is paid software. Make sure you have the license and download before removing it.")

    def _remove_app(self, plan: Plan, p: dict[str, Any], data: bool) -> None:
        if macapps.running(p):
            raise ActionError(f"{p['name']} is open. Quit it first")
        if p["manager"] != "cask" and not p["mine"]:
            raise ActionError(f"macOS wants your password to remove {p['name']}. Press Show in Finder and drag it to the Trash")
        users = sorted({q["name"] for q in self.store.active if q["kind"] in ("mcp", "hook") and _starts_in(q, p["path"])})
        if word := guard.protected(*users):
            raise ActionError(f"{word} runs on {p['name']}, and {guard.kept(word)}")
        if users:
            plan.warn(f"{join(users)} {'runs' if len(users) == 1 else 'run'} on {p['name']} and will stop working.")
        if macapps.STORES & {str(p.get("bundle_id")).lower(), p["name"].lower()}:
            plan.warn(f"What runs inside {p['name']}, such as containers or virtual machines, stops working until it is back. What they hold stays on this Mac.")
        plan.refresh, plan.only = ("tools", *(["ai"] if plan.only or "ai" in plan.refresh and plan.ops else [])), {"macapp", "brew", *(plan.only or set())}          # also what other items in the same plan need
        if p["manager"] == "cask":
            plan.add(f"Uninstall {p['name']} with Homebrew", plan.command(["brew", "uninstall", "--cask", p["ref"]], undo=["brew", "install", "--cask", p["ref"]], app=p))
            plan.undo = "reinstall"
            plan.warn("If it stops because it needs your password, run the command it shows in Terminal.")
        else:
            plan.add(f"Move {show(p['path'])} to the backup folder", {"op": "stash_app", "path": p["path"], "app": p})
            plan.warn("Its space comes free when you delete the backup in Activity and undo.")
        left = macapps.leftovers(p, [t for t in self.store.tools if t["kind"] == "macapp"])
        if left:
            plan.option = {"key": "data", "label": "Also move its settings and data to the backup folder", "on": data}
        if left and data:
            for path in left:
                plan.add(f"Move its data {show(path)} to the backup folder", {"op": "stash_app", "path": str(path), "of": p["path"], "soft": True})
        elif left:
            plan.warn(f"Its settings and data stay ({len(left)} place{'s' if len(left) != 1 else ''} in your Library), so it picks up where it left off if you install it again.")
        if p.get("policy") == "PAID_PORTAL":
            plan.warn("This is paid software. Make sure you have the license and download before removing it.")
        plan.type_name = p["name"]

    # -------------------------------------------------------- Ubuntu's own software
    def _users(self, p: dict[str, Any]) -> list[str]:
        """The servers and hooks that run on it."""
        found = next((i.get("usedBy") for i in self.store.public()["items"] if any(q["id"] == p["id"] for q in i["placements"])), None) or []
        return sorted({u["name"] for u in found})

    def _remove_ubuntu(self, plan: Plan, chosen: list[dict[str, Any]], data: bool) -> None:
        plan.refresh, plan.only = tuple(dict.fromkeys((*plan.refresh, "tools"))), {"macapp", "apt", *(plan.only or set())}
        for p in chosen:
            if p["kind"] == "macapp" and macapps.running(p):
                raise ActionError(f"{p['name']} is open. Quit it first")
            if users := self._users(p):
                plan.warn(f"{join(users)} {'runs' if len(users) == 1 else 'run'} on {p['name']} and will stop working.")
            plan.type_name = p["name"]
        kinds, title = set(), lambda rows: join([p["name"] for p in rows])
        if rows := [p for p in chosen if p["manager"] == "apt"]:
            names = [p["ref"] for p in rows]
            self._apt_check(["remove", *names], names)
            plan.add(f"Uninstall {title(rows)} with apt. Ubuntu asks for your password", {**self._apt_op(plan, "remove", names), "idle": [p for p in rows if p["kind"] == "macapp"]})
            plan.warn("Settings stay on this computer, so it picks up where it left off if you install it again.")
            if bins := [b for p in rows for b in p.get("bins") or []]:
                plan.warn("These commands go away: " + ", ".join(bins[:12]) + ("…" if len(bins) > 12 else ""))
            kinds.add("reinstall")
        for rows in [[p for p in chosen if p["manager"] == "snap" and not p.get("classic")], *([p] for p in chosen if p["manager"] == "snap" and p.get("classic"))]:
            if rows:
                names, classic = [p["ref"] for p in rows], ["--classic"] if rows[0].get("classic") else []
                plan.add(f"Uninstall {title(rows)} with Snap. Ubuntu asks for your password", plan.command([*UNINSTALL["snap"], *names], undo=[*INSTALL["snap"], *names, *classic], idle=[p for p in rows if p["kind"] == "macapp"]))
                plan.warn("Snap keeps a copy of its data for about a month. Undo installs it again without that data; to get the data back too, run in Terminal: snap saved, and then sudo snap restore with the number it shows.")
                kinds.add("reinstall")
        flat = [p for p in chosen if p["manager"] == "flatpak"]
        for user, origin in dict.fromkeys((bool(p.get("user")), p.get("origin") or "flathub") for p in flat):
            rows, scope = [p for p in flat if (bool(p.get("user")), p.get("origin") or "flathub") == (user, origin)], "--user" if user else "--system"
            names = [p.get("copy") or p["ref"] for p in rows]
            plan.add(f"Uninstall {title(rows)} with Flatpak", plan.command([*UNINSTALL["flatpak"], scope, *names], undo=["flatpak", "install", "-y", "--noninteractive", scope, origin, *names], idle=[p for p in rows if p["kind"] == "macapp"]))
            kinds.add("reinstall")
        going = {p["id"] for p in chosen}
        stay = [t for t in self.store.tools if t["id"] not in going]
        left = [(p, path) for n, p in enumerate(flat) if p["ref"] not in {q["ref"] for q in flat[:n]} for path in macapps.leftovers(p, stay)]
        for p in flat:
            if any(t.get("manager") == "flatpak" and t["ref"] == p["ref"] for t in stay):
                plan.warn(f"Another copy of {p['name']} stays, and both use the same settings and data. So those stay too.")
        if left:
            plan.option = {"key": "data", "label": "Also move its settings and data to the backup folder", "on": data}
            for p, path in left if data else ():
                plan.add(f"Move its data {show(path)} to the backup folder", {"op": "stash_app", "path": str(path), "of": p["path"], "also": [str(place / "app" / p["ref"]) for place in (P.home / ".local/share/flatpak", Path("/var/lib/flatpak"))], "soft": True})
            if not data:
                plan.warn("Its settings and data stay, so it picks up where it left off if you install it again.")
        for p in chosen:
            if p["manager"] == "appimage":
                if macapps.replaced(p):
                    raise ActionError(f"There is another file in {show(p['path'])} by now than the one on this page. Press Rescan and look again")
                plan.add(f"Move {show(p['path'])} to the backup folder", {"op": "stash_app", "path": p["path"], "app": p})
                for path in macapps.menu_files(p):
                    plan.add("Take it out of the app menu", {"op": "stash_app", "path": str(path), "soft": True})
                plan.warn("Its space comes free when you delete the backup in Activity and undo.")
                kinds.add("full")
        plan.undo = kinds.pop() if len(kinds) == 1 and len(plan.steps) <= len(chosen) + len(left) + 1 else "some"

    def _apt_check(self, args: list[str], may_go: list[str]) -> dict[str, Any]:
        """Ask apt what it would do. Nothing may go that was not chosen."""
        look = macapps.simulate(args)
        if look["error"]:
            raise ActionError(f"apt can’t do this: {look['error']}")
        extra = sorted(set(look["remove"]) - set(may_go))
        if extra:
            others = f"{join(extra[:6])}{' and others' if len(extra) > 6 else ''}"
            raise ActionError(f"This would also remove {others}, so the panel won’t do it" + (". Remove those first if you don’t need them" if args[0] == "remove" else ""))
        return look

    def _apt_op(self, plan: Plan, what: str, names: list[str], **more: Any) -> dict[str, Any]:
        back = {"remove": "install", "install": "remove"}.get(what)
        step = lambda w: {"op": "apt", "argv": macapps.apt_command(w, names), "shown": macapps.apt_command(w, names, shown=True), "check": ["install", "--only-upgrade", *names] if w == "update" else [w, *names], "allow": names if w == "remove" else []}  # noqa: E731
        plan.command(step(what)["shown"])
        return {**step(what), "undo": step(back) if back else None, **more}

    def _apt_along(self, look: dict[str, Any], chosen: set[str]) -> None:
        """apt changes other packages along with the ones that were chosen. The rules count for those as well."""
        for name in sorted({*look["add"], *look["newer"]} - chosen):
            if reason := next((guard.LOCKED[rule] for kind in ("apt", "apt-app") if (rule := guard.policy(f"{kind}:{name}", name, "application", None)) in guard.LOCKED), None) or name in look["add"] and guard.never("apt", name):
                raise ActionError(f"apt would also change {name}, and that one stays as it is. {reason}")

    def _update_ubuntu(self, plan: Plan, rows: list[tuple[dict[str, Any], dict[str, Any]]], routine: bool = False) -> str:
        plan.refresh, plan.only = tuple(dict.fromkeys((*plan.refresh, "tools"))), {"macapp", "apt", *(plan.only or set())}
        several, kinds = len(rows) > 1, set()
        title = lambda part: join([f"{p['name']} from {p['version']} to {hit['latest']}" if p["version"] else p["name"] for p, hit in part])  # noqa: E731
        for manager in ("apt", "snap", "flatpak"):
            part = [(p, hit) for p, hit in rows if p["manager"] == manager]
            for group in [[r for r in part if not r[0].get("user")], [r for r in part if r[0].get("user")]]:
                if not group:
                    continue
                whose = {"for": [p["id"] for p, _ in group]}
                names, still = [p.get("copy") or p["ref"] for p, _ in group], partial(_same_offer, manager, [(p, hit["latest"]) for p, hit in group])
                open_now = [p["name"] for p, _ in group if p["kind"] == "macapp" and macapps.running(p)]
                quiet = {"idle": [p for p, _ in group if p["kind"] == "macapp" or p.get("policy") == "SKIP_IF_RUNNING"]} if routine else {}          # looked at once more right before it starts
                if manager == "apt":
                    look = self._apt_check(["install", "--only-upgrade", *names], [])
                    more = sorted({*look["add"], *look["newer"]} - set(names))
                    self._apt_along(look, set(names))
                    if other := next((p for p, hit in group if look["newer"].get(p["ref"]) != hit["latest"]), None):
                        raise ActionError(f"There is another version of {other['name']} by now than the one on this page. Check for updates and look again")
                    plan.add(f"Update {title(group)} with apt. Ubuntu asks for your password", {**self._apt_op(plan, "update", names), "soft": several, "versions": {n: v for n, v in look["newer"].items() if n in names}, "along": more, **whose, **quiet})
                    if more:
                        plan.warn(f"apt also installs or updates {len(more)} package{'s' if len(more) != 1 else ''} that {'these need' if several else 'it needs'}: {', '.join(more[:8])}{'…' if len(more) > 8 else ''}.")
                    if open_now:
                        plan.warn(f"{join(open_now)} {'is' if len(open_now) == 1 else 'are'} open. Close and open {'it' if len(open_now) == 1 else 'them'} again to use the new version.")
                    kinds.add("none")
                    continue
                if open_now and manager == "snap":
                    raise ActionError(f"{open_now[0]} is open. Quit it first, then update it")
                if manager == "snap":
                    revision = str(group[0][0].get("revision") or "")
                    back = ["pkexec", "/usr/bin/snap", "revert", names[0], *(["--revision", revision] if re.fullmatch(r"x?\d+", revision) else [])] if len(names) == 1 else None          # the one that is here now, also after Snap updated it again by itself
                    plan.add(f"Update {title(group)} with Snap. Ubuntu asks for your password", plan.command(["pkexec", "/usr/bin/snap", "refresh", *names], undo=back, soft=several, still=still, idle=[p for p, _ in group if p["kind"] == "macapp"], **whose))
                    kinds.add("older" if back else "none")
                else:
                    plan.add(f"Update {title(group)} with Flatpak", plan.command(["flatpak", "update", "-y", "--noninteractive", "--user" if group[0][0].get("user") else "--system", *names], soft=several, still=still, **whose, **quiet))
                    kinds.add("none")
        return kinds.pop() if len(kinds) == 1 else "some"

    def _install_ubuntu(self, manager: str, name: str) -> Plan:
        plan = Plan(f"Install {name}", refresh=("tools", "ai"), only={"macapp", "apt"})
        info = {"apt": macapps.apt_lookup, "snap": macapps.snap_lookup, "flatpak": macapps.flatpak_lookup}[manager](name)
        if info is None:
            raise ActionError(f"{scan_tools.LABEL[manager]} did not answer, so {name} could not be looked up. Check your internet connection and try again")
        if not info:
            raise ActionError(f"{scan_tools.LABEL[manager]} has no package called {name}" + (". Flathub names look like org.gimp.GIMP" if manager == "flatpak" else ""))
        plan.steps.append(" · ".join(x for x in (name + (f" {info['version']}" if info.get("version") else ""), info.get("desc"), info.get("maker") and f"by {info['maker']}", info.get("home")) if x))
        if manager == "apt":
            if macapps.has_package(name):
                raise ActionError(f"{name} is already installed with apt")
            look = self._apt_check(["install", name], [])
            self._apt_along(look, {name})
            more = sorted({*look["add"], *look["newer"]} - {name})
            plan.add("Install it with apt" + (f", with {len(more)} other package{'s' if len(more) != 1 else ''} it needs" if more else "") + ". Ubuntu asks for your password", self._apt_op(plan, "install", [name], along=more))
            if more:
                plan.warn(f"These come with it, and stay if you undo this: {', '.join(more[:10])}{'…' if len(more) > 10 else ''}.")
        elif manager == "snap":
            classic = ["--classic"] if info.get("classic") else []
            plan.add("Install it with Snap. Ubuntu asks for your password", plan.command([*INSTALL["snap"], name, *classic], undo=[*UNINSTALL["snap"], name], here=partial(scan_tools.present, manager, name)))
            if classic:
                plan.warn("This snap is not kept apart from the rest: it can open the same files you can. Only continue if you trust its maker.")
        else:
            if "flathub" not in macapps.remotes():
                raise ActionError("Flathub is not set up on this computer yet. Run this once in Terminal: flatpak remote-add --if-not-exists flathub https://flathub.org/repo/flathub.flatpakrepo")
            plan.add("Install it with Flatpak, from Flathub", plan.command([*INSTALL["flatpak"], name], undo=[*UNINSTALL["flatpak"], name], here=partial(scan_tools.present, manager, name)))
        return plan

    def _still_loaded(self, plan: Plan, chosen: list[dict[str, Any]]) -> None:
        """Say so when an app will still find the item in another folder it reads."""
        ids = {p["id"] for p in chosen}
        gone = {op["path"] for op in plan.ops if op["op"] == "stash"}
        for name, kind in sorted({(p["name"], p["kind"]) for p in chosen if p["kind"] in ("skill", "mcp") and p["scope"] == "user"}):
            apps = {a["id"] for p in chosen if p["name"] == name for a in p["apps"]}
            left: dict[str, set[str]] = {}
            for q in self.store.active:
                if q["kind"] == kind and q["name"] == name and q["scope"] == "user" and q["id"] not in ids and not q["bundle"] and q["path"] not in gone:
                    for a in q["apps"]:
                        if a["id"] in apps and installed(BY_ID[a["id"]]):
                            left.setdefault(show(q["path"]), set()).add(BY_ID[a["id"]].name)
            for path, who in left.items():
                plan.warn(f"{join(sorted(who))} will still load {name} from {path}.")

    def _restart_note(self, plan: Plan, places: list[dict[str, Any]]) -> None:
        for app_id in {a["id"] for p in places for a in p["apps"] if a["how"] == "own"}:
            app = BY_ID[app_id]
            if app.reload and installed(app) and app.reload not in plan.after:
                plan.after.append(app.reload)

    def _extension_cli(self, app: App) -> str:
        cli = next((found for c in app.extension_cli if (found := which(c))), None)
        if not cli:
            raise ActionError(f"{app.name} is not installed")
        return cli

    # -------------------------------------------------------- deploy
    def _targets(self, request: dict[str, Any], kind: str) -> list[tuple[App, str | None]]:
        out: list[tuple[App, str | None]] = []
        for target in request.get("targets") or []:
            app = BY_ID.get(str(target.get("app")))
            project = target.get("project")
            if project:
                project = str(P.expand(str(project)))
                if not inside(project, P.home) or project == str(P.home) or not os.path.isdir(project):
                    raise ActionError("Choose a project folder inside your home folder")
                if reason := guard.lock_reason(show(project)):
                    raise ActionError(f"{os.path.basename(project)} can’t be changed here. {reason}")
            possible = app and ((app.project_skills if project else app.skills) and not app.extra.get("no_deploy") if kind == "skill"
                                else (app.project_mcp if project else app.mcp) if kind == "mcp" else app.extensions and not project)
            if not app or not possible:
                raise ActionError(f"{app.name if app else 'That app'} can’t take this {'in a project' if project else 'item'}")
            if (app, project) not in out:
                out.append((app, project))
        if not out:
            raise ActionError("Choose where to deploy it")
        return out

    def deploy(self, request: dict[str, Any]) -> Plan:
        source = self._placements([request.get("id")])[0]
        if guard.by_name(source["lock"]):
            raise ActionError(source["lock"])
        if source["kind"] == "skill":
            if source["status"] != "ok" and source["status"] != "off":
                raise ActionError("This copy can’t be read, so it can’t be deployed")
            plan = Plan(f"Deploy {source['name']}")
            own = not source["bundle"] and source["scope"] == "user"
            self._put_skill(plan, source["name"], Path(os.path.realpath(source["path"])), self._targets(request, "skill"),
                            link=request.get("mode") != "copy" and own, master_in_place=own)
            return plan
        if source["kind"] == "mcp":
            server = self._portable(source)
            plan = Plan(f"Deploy {source['name']}")
            self._put_mcp(plan, source["name"], server, self._targets(request, "mcp"), dropped=source["mcp"].get("other") or [])
            return plan
        if source["kind"] == "extension":
            plan = Plan(f"Install {source['name']} in more editors")
            for app, _ in self._targets(request, "extension"):
                cli, here = self._extension_cli(app), partial(_has_extension, app, source["extension"])
                if here():
                    plan.warn(f"{app.name} already has it.")
                    continue
                plan.add(f"Install it in {app.name}", plan.command([cli, "--install-extension", source["extension"]], undo=[cli, "--uninstall-extension", source["extension"]], here=here))
                plan.warn("Grok Build and Antigravity use a different extension store, so not every extension is available there.")
            return plan
        raise ActionError(f"{source['name']} can’t be deployed to other apps")

    def _portable(self, source: dict[str, Any]) -> dict[str, Any]:
        server = canonical(self.server_entry(source))
        if any("CLAUDE_PLUGIN_ROOT" in a or "extensionPath" in a for a in [str(server["command"]), *server["args"]]):
            raise ActionError("This server only works from inside its plugin")
        return server

    def server_entry(self, source: dict[str, Any]) -> dict[str, Any]:
        """A server's settings, read fresh from its file. Holds secrets: never send it to the browser."""
        if source["kind"] != "mcp" or not source.get("keys"):
            raise ActionError(f"{source['name']} has no settings the panel can read")
        data = self._config(source["path"])
        entry = get_entry(data, source["keys"], source["name"])
        if not isinstance(entry, dict) and source["bundle"]:
            entry = data.get(source["name"])
        if not isinstance(entry, dict):
            raise ActionError("That server is no longer in its file. Refresh and try again")
        return entry

    def test(self, placement_id: str, *, asked: bool = False, shown: str | None = None, stamp: str | None = None) -> dict[str, Any]:
        """Start or call one server the way an app would. Changes nothing. A server of a project is only started or called when somebody asked for that one: the project says what runs, or which address gets the call.
        `shown` and `stamp` are what the person saw when they asked."""
        p = self._placements([placement_id])[0]
        entry = self.server_entry(p)
        tested = {**p, **scan_ai.what_runs(entry)}
        if p["project"] and not asked:
            return {"at": time.time(), "ms": 0, "state": "unknown", "note": "It belongs to a project, and testing it " + ("starts a program of that project" if canonical(entry)["transport"] == "stdio" else "calls the address that project gives") + ". Press Test on it if you trust it"}
        if not asked and (entry.get("disabled") is True or entry.get("enabled") is False or not p["enabled"] or p.get("unsure")):          # also when that happened after the scan
            if p.get("unsure"):
                return {"at": time.time(), "ms": 0, "state": "unknown", "note": "The settings that say whether it is switched on can’t be read, so it is not started. Press Test on it to test it anyway"}
            return {"at": time.time(), "ms": 0, "state": "unknown", "note": "It is switched off, so it is not started. Press Test on it to test it anyway"}
        if not asked and p.get("of") and scan_ai.plugin_is_on(p) is not True:
            return {"at": time.time(), "ms": 0, "state": "unknown", "note": "The plugin it belongs to is switched off, so it is not started. Press Test on it to test it anyway"}
        if p["project"] and asked and stamp is None and shown is not None:
            raise ActionError("Load this page again first, so that it is certain what you are starting")
        if shown is not None and VAULT.scrub(P.shorten(scan_ai.starts(public_mcp(entry)))) != shown or stamp is not None and stamp != server_stamp(tested):
            raise ActionError(f"The settings of {p['name']} changed after this page was loaded, so it was not started. Look at what it runs now, then press Test again")
        result = mcp_test.run(entry, project=p["project"], plugin=os.path.dirname(p["path"]) if p["bundle"] else None, beside=os.path.dirname(p["path"]), outside=not p["project"] or asked)
        self.store.remember_test(p["id"], result, tested)
        return VAULT.scrub_data(result)

    def _config(self, path: str) -> Any:
        try:
            return load(path)
        except ConfigError as error:
            raise ActionError(f"{show(path)} can’t be read: {error}") from error

    def _put_skill(self, plan: Plan, name: str, source: Path, targets: list[tuple[App, str | None]], *, link: bool, master_in_place: bool,
                   origin: dict[str, Any] | None = None) -> None:
        if not SKILL_NAME.match(name):
            raise ActionError(f"“{name}” is not a usable skill folder name")
        outside = next((f for f in source.rglob("*") if f.is_symlink() and not inside(os.path.realpath(f), source)), None)
        if outside:
            raise ActionError(f"The skill has a link to a file outside its own folder ({outside.name}), so it won’t be copied")
        # The shared ~/.agents/skills folder goes first, so other apps can link to it.
        targets = sorted(targets, key=lambda t: (t[1] is not None, t[0].id != "codex"))
        master, used = source if master_in_place else None, set()
        for app, project in targets:
            root = Path(project) / app.project_skills[0] if project else P.expand(app.skills[0])
            where = Path(os.path.realpath(root)) / name
            _own_place(root, project)
            _check_removable(where)                          # what the panel could not take away again, it does not put there
            if str(where) in used:
                continue
            used.add(str(where))
            first = len(plan.ops)
            place = f"{app.name}{f' in {os.path.basename(project)}' if project else ''} ({show(root / name)})"
            if os.path.lexists(where):
                if os.path.realpath(where) == os.path.realpath(source) or (master and os.path.realpath(where) == str(master)):
                    plan.warn(f"{place} already has {name}.")
                    continue
                if reason := guard.lock_reason(name, show(where), show(os.path.realpath(where))) or guard.named("agent-skill", name):
                    raise ActionError(f"The {name} that is in {place} now can’t be replaced. {reason}")
                plan.add(f"Move the {name} already in {place} to the backup folder", {"op": "stash", "path": str(where)})
            if link and master and not project:
                target = os.path.relpath(master, where.parent)
                plan.add(f"Link {name} into {place}", {"op": "link", "path": str(where), "target": target})
            else:
                plan.add(f"Copy {name} into {place}", {"op": "copy", "src": str(source), "path": str(where)})
                if origin:
                    plan.ops.append({"op": "origin", "path": str(where), "record": origin})
                elif P.tilde(where) in _origins():               # it says where the one before came from
                    plan.ops.append({"op": "forget", "path": str(where)})
                if not project and master is None:
                    master = where
            plan.ops[first:] = _part(str(where), *plan.ops[first:])
            if project:
                plan.projects.add(project)
            if app.reload and app.reload not in plan.after:
                plan.after.append(app.reload)
            if not installed(app):
                plan.warn(f"{app.name} is not installed on this {system.COMPUTER}.")

    def _put_mcp(self, plan: Plan, name: str, server: dict[str, Any], targets: list[tuple[App, str | None]], *, dropped: list[str] = ()) -> None:  # type: ignore[assignment]
        if not NAME.match(name):
            raise ActionError("Use only letters, numbers, dashes and underscores in the name")
        VAULT.learn_entry(server)
        private = has_private_values(server)
        for app, project in targets:
            if server["transport"] not in app.transports:
                kind = "remote servers" if server["transport"] != "stdio" else "local servers"
                raise ActionError(f"{app.name} can’t use {kind} from its settings file" + (". Add it as a connector on claude.ai instead" if app.id == "claude-desktop" else ""))
            file = app.project_mcp if project else app.mcp
            path = Path(project) / file.path if project else P.expand(file.path)  # type: ignore[union-attr]
            value, keys = native(app, server), [file.key]  # type: ignore[union-attr]
            off = app.toggle in ("enabled", "disabled")
            if not server["enabled"] and off:
                value[app.toggle] = app.toggle == "disabled"  # type: ignore[index]
            if reason := scan_ai.file_lock(path, project):
                raise ActionError(f"{show(path)} can’t be changed here. {reason}")
            _own_place(path, project)
            existing = get_entry(self._config(str(path)), keys, name)
            place = f"{app.name}{f' in {os.path.basename(project)}' if project else ''} ({show(path)})"
            if existing is not None:
                if canonical(existing) == canonical(value):
                    plan.warn(f"{place} already has it.")
                    continue
                if reason := scan_ai.entry_lock(name, existing, path, project) if isinstance(existing, dict) else guard.lock_reason(name):
                    raise ActionError(f"The “{name}” that is in {place} now can’t be replaced. {reason}")
                plan.add(f"Replace the “{name}” entry in {place}", {**self._mcp_op(str(path), keys, name, value), "seen": _print(existing)})
            else:
                plan.add(f"Add “{name}” to {place}" + ("" if server["enabled"] else ", switched off" if off else ""), {**self._mcp_op(str(path), keys, name, value), "seen": _print(None)})
            if not server["enabled"] and not off:
                plan.warn(f"{name} is switched off where it comes from, but {app.name} has no switch in its settings, so it will be on there.")
            if private and project:
                plan.warn(f"{name} has private values such as a key or token. They would be written into {show(path)}, which could be shared through git.")
            elif private:
                plan.warn(f"The private values of {name} (keys or tokens) are copied too. They are never shown here.")
            if private and path.exists() and path.stat().st_mode & 0o077:
                plan.warn(f"Other accounts on this {system.COMPUTER} can read {show(path)} now. That stops with this, because there will be a key in it.")
            if project and app.id == "claude-code":
                plan.warn("Claude Code asks you to approve project servers the first time it opens the project.")
            if app.reload and app.reload not in plan.after:
                plan.after.append(app.reload)
            if not installed(app):
                plan.warn(f"{app.name} is not installed on this {system.COMPUTER}.")
            if server.get("cwd") and "cwd" not in value:
                plan.warn(f"{app.name} can’t be told which folder to start {name} in, so that is left out.")
        if any("${workspaceFolder}" in a for a in server["args"]):
            plan.warn("Its settings use ${workspaceFolder}, which only some editors understand.")
        if dropped:
            plan.warn(f"App-specific settings are not carried over: {', '.join(dropped)}.")
        if server["command"] and not which(str(server["command"])):
            plan.warn(f"The command “{os.path.basename(str(server['command']))}” is not on this {system.COMPUTER} yet, so the server can’t start.")

    # -------------------------------------------------------- toggle
    def toggle(self, request: dict[str, Any]) -> Plan:
        p, on = self._placements([request.get("id")])[0], bool(request.get("on"))
        if guard.by_name(p["lock"]) or not p.get("toggle"):
            raise ActionError(p["lock"] or "This app has no on/off switch for it")
        app, word = BY_ID[p["apps"][0]["id"]], "on" if on else "off"
        plan = Plan(f"Turn {p['name']} {word}")
        step = f"Turn it {word} in {app.name}"
        if p["kind"] == "mcp":
            if p["lock"]:
                raise ActionError(p["lock"])
            plan.add(step, {"op": "config", "file": p["path"], "keys": [*p["keys"], p["name"]], "name": p["toggle"], "value": on if p["toggle"] == "enabled" else not on, "within": _print(self.server_entry(p))})
        elif p["toggle"] == "settings":
            plan.add(step, {"op": "config", "file": str(P.expand(".claude/settings.json")), "keys": ["enabledPlugins"], "name": p["plugin"], "value": on})
        elif app.id == "codex":
            plan.add(step, {"op": "config", "file": str(P.expand(".codex/config.toml")), "keys": ["plugins", p["plugin"]], "name": "enabled", "value": on})
        else:
            verbs = ("enable", "disable") if on else ("disable", "enable")
            cli = {"claude-code": "claude", "antigravity": "agy", "grok": "grok"}[app.id]
            scope = ["-s", p.get("plugin_scope") or "user"] if cli == "claude" else []
            plan.add(step, plan.command([cli, "plugin", verbs[0], p["plugin"], *scope], cwd=p["project"], undo=[cli, "plugin", verbs[1], p["plugin"], *scope]))
        self._restart_note(plan, [p])
        return plan

    # -------------------------------------------------------- install
    def add_mcp(self, request: dict[str, Any]) -> Plan:
        name, entry = str(request.get("name") or "").strip(), request.get("server")
        if isinstance(entry, str):
            try:
                entry = loads(entry, "json")
            except ConfigError as error:
                raise ActionError(f"That is not valid JSON: {error}") from error
            for key in ("mcpServers", "servers", "mcp_servers", "mcp"):
                if isinstance(entry, dict) and isinstance(entry.get(key), dict):
                    entry = entry[key]
            if isinstance(entry, dict) and not any(isinstance(entry.get(k), (str, list)) for k in ("command", "url", "serverUrl", "httpUrl")):
                if len(entry) != 1:
                    raise ActionError("Paste one server at a time")
                found, entry = next(iter(entry.items()))
                name = name or str(found)
        if not isinstance(entry, dict):
            raise ActionError("Describe the server first")
        server = canonical(entry)
        if server["transport"] == "stdio" and (not isinstance(server["command"], str) or not server["command"].strip()):
            raise ActionError("Give the command that starts the server")
        if server["transport"] != "stdio" and not re.match(r"^https?://[^\s/]+", str(server["url"] or "")):
            raise ActionError("Give a command, or a web address that starts with https://")
        for field in ("env", "headers"):
            if any(not isinstance(v, str) or not k.strip() for k, v in server[field].items()):
                raise ActionError("Variables and headers need a name and a text value")
        plan = Plan(f"Add MCP server {name}")
        self._put_mcp(plan, name, server, self._targets(request, "mcp"), dropped=public_mcp(entry).get("other") or [])
        if server["transport"] == "stdio":
            plan.warn(f"Apps will run this command on your {system.COMPUTER} with your permissions. Only add servers you trust.")
        plan.report = [vet.server(name, server)]
        return plan

    def fetch_skills(self, source: str) -> dict[str, Any]:
        """Download or open a source and list the skills in it. Nothing from it is run."""
        source = source.strip()
        root, origin = private_dir(P.state / "staging"), {"source": source, "date": datetime.now().date().isoformat()}
        for old in root.iterdir():                       # another open panel can be using its own download, so only the age counts
            try:
                if time.time() - max(old.stat().st_mtime, self.staging.get(old.name, {}).get("time", 0)) > 2 * 3600:
                    shutil.rmtree(old, ignore_errors=True)
                    self.staging.pop(old.name, None)
            except OSError:
                continue
        key, sub = secrets.token_hex(8), ""
        github = re.fullmatch(r"(?:https://github\.com/)?([A-Za-z0-9][\w.-]*)/([\w.-]+?)(?:\.git)?(?:/tree/([\w.-]+)(?:/(.+?))?)?/?", source)
        if source.startswith(("/", "~")):
            folder = P.expand(source)
            if not folder.is_dir():
                raise ActionError("That folder does not exist")
            if not inside(os.path.realpath(folder), P.home):
                raise ActionError("Choose a folder inside your home folder")
            if os.path.realpath(folder) in {str(P.home), *(str(P.home / n) for n in ("Library", ".Trash", ".local", ".cache", ".config"))}:
                raise ActionError("That folder holds far more than skills. Choose the folder the skills are in")
            if is_dataless(folder):
                raise ActionError("That folder is only in iCloud. Open it in Finder first, so that it is downloaded")
            origin["source"] = show(folder)
        elif github or re.fullmatch(r"https://[\w.-]+(?::\d+)?/[\w./~+-]+", source):
            url, branch = source, None
            if github:
                owner, repo, branch, sub = github.groups()
                url = f"https://github.com/{owner}/{repo}.git"
                origin |= {"source": f"{owner}/{repo}", "url": f"https://github.com/{owner}/{repo}", **({"branch": branch} if branch else {})}
            folder = root / key
            if not which("git"):
                raise ActionError("That needs git, which is not on this computer yet. Ubuntu packages has it" if system.LINUX else "That needs git, which is not on this Mac yet. Run this once in Terminal, and press Install in the window that opens: xcode-select --install")
            argv = ["git", *updates.GIT_SAFE, "clone", "--quiet", "--depth", "1", *(["--branch", branch] if branch else []), "--", url, str(folder)]
            try:
                done = subprocess.run(argv, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL, env=updates.git_env())
            except subprocess.TimeoutExpired as error:
                raise ActionError("The download took too long") from error
            if done.returncode:
                raise ActionError("Could not download it: " + VAULT.scrub((done.stderr.strip().splitlines() or ["unknown error"])[-1])[:300])
        else:
            raise ActionError(f"Enter a GitHub address such as owner/repo, an https git address, or a folder on this {system.COMPUTER}")
        base = folder / sub if sub else folder
        if not inside(os.path.realpath(base), os.path.realpath(folder)):
            raise ActionError("That path leaves the repository")
        found, seen = [], set()
        for doc in _skill_docs(base):
            place = doc.parent
            meta = front_matter(doc)
            name = place.name if place != folder else (meta.get("name") or github and github.group(2) or folder.name)
            if not SKILL_NAME.match(str(name)) or name in seen:
                continue
            seen.add(name)
            files = [f for f in place.rglob("*") if f.is_file() and ".git" not in f.relative_to(place).parts]
            scripts = [str(f.relative_to(place)) for f in files if f.suffix in (".sh", ".py", ".js", ".mjs", ".ts", ".rb", ".pl", ".zsh") or os.access(f, os.X_OK)]
            found.append({"name": name, "desc": about(meta.get("description", ""))[:600], "files": len(files), "scripts": scripts[:20], "path": str(place),
                          "origin": {"path": str(place.relative_to(folder)), "hash": updates.tree_hash(place)} if origin.get("url") else {}})
        if not found:
            raise ActionError("No skills found there (looked for SKILL.md files)")
        self.staging[key] = {"time": time.time(), "skills": {s["name"]: s for s in found}, "origin": origin}
        return VAULT.scrub_data({"key": key, "source": origin["source"], "skills": [{k: v for k, v in s.items() if k not in ("path", "origin")} for s in found]})

    def staged_text(self, key: str, name: str) -> str:
        skill = self.staging.get(key, {}).get("skills", {}).get(name)
        if not skill:
            raise ActionError("That download has expired. Look it up again")
        return (Path(skill["path"]) / "SKILL.md").read_text(encoding="utf-8", errors="replace")[:200_000]

    def install_skills(self, request: dict[str, Any]) -> Plan:
        stage = self.staging.get(str(request.get("key")))
        names = [str(n) for n in request.get("names") or []]
        if not stage or not names or any(n not in stage["skills"] for n in names):
            raise ActionError("Choose at least one skill. If this page has been open a while, look the source up again")
        targets = self._targets(request, "skill")
        plan = Plan(f"Install {names[0]}" if len(names) == 1 else f"Install {len(names)} skills")
        for name in names:
            self._put_skill(plan, name, Path(stage["skills"][name]["path"]), targets, link=request.get("mode") != "copy", master_in_place=False, origin={**stage["origin"], **stage["skills"][name]["origin"]})
        plan.report = [vet.folder(name, Path(stage["skills"][name]["path"])) for name in names]
        plan.warn("Skills tell your AI apps what to do, and can include scripts they may run. Only install from people you trust.")
        return plan

    def install_package(self, request: dict[str, Any]) -> Plan:
        manager, name = str(request.get("manager")), str(request.get("name") or "").strip()
        if manager not in INSTALL:
            raise ActionError("Choose where to install from")
        if manager in LOWERCASE:                                 # a phone or Mac keyboard may have made the first letter a capital
            name = re.sub(r"^@?[^@]+", lambda m: m[0].lower(), name)
        if not PACKAGE[manager].match(name):
            raise ActionError("That doesn’t look like a package name")
        if not which(INSTALL[manager][0]):
            raise ActionError(f"{scan_tools.LABEL[manager]} is not on this {system.COMPUTER} yet" + {"brew": ". The website brew.sh has the one command that installs it", "cask": ". The website brew.sh has the one command that installs it", "npm": ". It comes with Node, which nodejs.org has"}.get(manager, ""))
        bare = re.sub(r"(?<=.)@[^/]*$", "", name) if manager in ("npm", "pnpm", "bun") else re.sub(r"(\[.*\])?(==.*)?$", "", name) if manager in ("uv", "pipx") else name
        self._may_install(manager, bare)
        if manager in UBUNTU:
            return self._install_ubuntu(manager, name)
        if system.LINUX and manager in ("npm", "pnpm") and scan_tools.needs_admin(manager):
            raise ActionError(f"{manager} on this computer installs for every account, so it needs your password. Run this in Terminal: sudo {manager} {'install' if manager == 'npm' else 'add'} -g {name}")
        plan = Plan(f"Install {name}", refresh=("tools", "ai"), only={GROUP_OF[manager], *({"macapp"} if manager == "cask" else ())})
        info = lookup(manager, name)
        if info is None and manager in ("brew", "cask"):          # it can be another name for one the rules forbid, and only Homebrew knows
            raise ActionError(f"Homebrew could not say what {name} is, so it can’t be checked against {system.RULES}. Try again in a moment")
        if info is None:
            plan.warn("Could not look this package up, so check the name carefully.")
        elif not info:
            raise ActionError(f"{scan_tools.LABEL[manager]} has no package called {name}")
        else:
            self._may_install(manager, info.get("name") or bare)          # Homebrew knows some packages by more than one name
            plan.steps.append(" · ".join(x for x in (info.get("name", name) + (f" {info['version']}" if info.get("version") else ""), info.get("desc"), info.get("home")) if x))
        plan.add(f"Install it with {scan_tools.LABEL[manager]}", plan.command([*INSTALL[manager], name], undo=[*UNINSTALL[manager], bare], here=partial(scan_tools.present, manager, (info or {}).get("name") or bare)))
        if manager in ("brew", "cask") and "/" in name:
            plan.warn("This comes from someone’s own Homebrew tap, not from Homebrew itself. Only continue if you trust them.")
        if manager == "cask":
            plan.warn(f"Some casks need your {system.COMPUTER} password. If this one does, it stops and shows the command to run in Terminal.")
        return plan

    def _may_install(self, manager: str, name: str) -> None:
        """Not when it is here already, because then Undo would uninstall the one that was there, and not when a rule says never to."""
        plain = lambda n: re.sub(r"[-_.]+", "-", re.sub(r"\[.*\]$", "", str(n))).lower() if manager in ("uv", "pipx") else str(n)  # noqa: E731
        if any(t["manager"] == manager and plain(name) in (plain(t["name"]), plain(t.get("ref"))) for t in self.store.tools):
            raise ActionError(f"{name} is already installed with {scan_tools.LABEL[manager]}. To change its version, use Updates")
        if reason := guard.never(manager, name):
            raise ActionError(f"{name} can’t be installed here. {reason}")

    def install_plugin(self, request: dict[str, Any]) -> Plan:
        app, ref = BY_ID.get(str(request.get("app"))), str(request.get("name") or "").strip()
        if not app or app.plugin_cli not in ("claude", "codex"):
            raise ActionError("Choose Claude Code or Codex")
        if not re.fullmatch(r"[A-Za-z0-9][\w.-]*@[A-Za-z0-9][\w.-]*", ref):
            raise ActionError("Write it as plugin@marketplace")
        argv, undo = (["claude", "plugin", "install", ref, "-s", "user"], ["claude", "plugin", "uninstall", ref, "-s", "user", "--keep-data"]) if app.plugin_cli == "claude" \
            else (["codex", "plugin", "add", ref], ["codex", "plugin", "remove", ref])
        plan = Plan(f"Install the {ref.split('@')[0]} plugin")
        here = partial(_has_plugin, app.plugin_cli, ref)
        if here():
            raise ActionError(f"{app.name} already has {ref}. To change its version, use Updates")
        plan.add(f"Install it in {app.name}", plan.command(argv, undo=undo, here=here))
        if app.plugin_cli == "claude":
            plan.report = [vet.plugin(ref)]
        else:
            plan.warn(f"The panel can’t look inside {app.name} plugins before they are installed, so read about this one in {app.name} first.")
        plan.warn(f"Plugins can add skills, hooks and servers that run on your {system.COMPUTER}. Only install ones you trust.")
        plan.after.append(app.reload)
        return plan

    # -------------------------------------------------------- update
    def update(self, request: dict[str, Any]) -> Plan:
        chosen, left = self._placements(request.get("ids"), 5000), []
        if isinstance(request.get("routine"), list):             # ticked with "all routine updates", so what is not routine after a closer look stays out
            for p in [p for p in chosen if p["id"] in request["routine"]]:
                hit = self.store.update_for(p)
                if hit and (reason := self._not_routine(p, self._newest(p, hit) if p.get("manager") else hit)):          # the version it would get now is the one that counts
                    left.append({"name": p["name"], "why": reason})
                    chosen.remove(p)
            if not chosen:
                raise ActionError("None of these is routine after a closer look. " + " ".join(f"{x['name']}: {x['why']}." for x in left)[:600])
        plan = Plan(f"Update {chosen[0].get('title') or chosen[0]['name']}" if len(chosen) == 1 else f"Update {len(chosen)} items")
        plan.skipped = left
        several, kinds, ubuntu = len(chosen) > 1, set(), []
        is_npm = lambda p: p.get("manager") == "npm" and p["name"] == "npm"  # noqa: E731
        for p in sorted(chosen, key=is_npm):          # npm last, because updating Node replaces it
            hit = self.store.update_for(p)
            if not hit and p.get("manager") == "cli" and p.get("updatable") and not clitools.KNOWN[p["ref"]].newest:
                hit = {"latest": None}                    # nowhere to look it up, but the tool can look for itself
            if not hit:
                raise ActionError(f"There is no newer version of {p['name']} on record. Check for updates again")
            reason = updates.blocked(p) if p.get("manager") else p["lock"]
            if reason:
                raise ActionError(f"{p['name']} can’t be updated here. {reason}")
            if p.get("manager") in UBUNTU:
                ubuntu.append((p, hit))
            elif p["kind"] == "skill":
                kinds.add(self._update_skill(plan, p, hit))
            elif p["kind"] == "plugin":
                kinds.add(self._update_plugin(plan, p, hit, several))
            else:
                first = len(plan.ops)
                kinds.add(self._update_tool(plan, p, hit, several, routine=request.get("routine") is True or p["id"] in (request.get("routine") or ())))
                for op in plan.ops[first:]:
                    if op["op"] == "run" and p["manager"] in ("npm", "pnpm", "bun", "uv", "pipx", "cargo") and "still" not in op:
                        op["still"] = partial(scan_tools.not_public, p)
                    op["for"] = [p["id"]]                    # which update never got anywhere, when this step fails
        if ubuntu:
            kinds.add(self._update_ubuntu(plan, ubuntu, bool(request.get("routine"))))
        same = {p["id"] for p, hit in ubuntu if hit["latest"] == "newer build"}          # a rebuilt app can keep its version number
        plan.undo = kinds.pop() if len(kinds) == 1 else "some"
        same |= {p["id"] for p in chosen if p.get("manager") == "cli" and not clitools.KNOWN[p["ref"]].newest}        # it can have been the newest already
        plan.expect = {p["id"]: (p["name"], p["version"]) for p in chosen if p.get("version") and p["kind"] != "skill" and p["id"] not in same}
        if along := sorted({t["name"] for p in chosen for t in self._along(p)} - {p["name"] for p in chosen}):
            plan.warn(f"Homebrew also updates {join(along[:8])}{' and others' if len(along) > 8 else ''}, because {'they belong' if len(along) > 1 else 'it belongs'} together with what you chose.")
        if not any(is_npm(p) for p in chosen):
            self._keep_npm(plan, chosen)
        self._restart_note(plan, chosen)
        return plan

    def update_all(self, request: dict[str, Any]) -> Plan:
        """Everything low-risk in one go, with a restore point first and a check afterwards."""
        plan, chosen = Plan("Update everything that is low-risk", refresh=("tools", "ai"), only=set()), []
        for p in [*self.store.active, *self.store.tools]:
            hit = self.store.update_for(p)
            if not hit:
                continue
            if reason := self._not_routine(p, hit):
                plan.skipped.append({"name": p["name"], "why": reason})
            else:
                chosen.append(p)
        part = None
        while chosen and not part:
            try:
                part = self.update({"ids": [p["id"] for p in chosen], "routine": True})
            except ActionError as error:                 # one that can't go along must not hold up the others
                culprit = self._culprit(chosen)
                if not culprit:
                    raise
                chosen.remove(culprit[0])
                plan.skipped.append({"name": culprit[0]["name"], "why": culprit[1] or str(error)})
        if not part:
            raise ActionError("There is nothing low-risk to update right now")
        tools = [{"id": p["id"], "name": p["name"], "version": p["version"], "command": command, "back": updates.previous(p), "place": p}
                 for p in chosen if p.get("manager") and (command := safe_updates.own_command(p))]
        servers = [{"id": p["id"], "name": p["name"]} for p in safe_updates.servers(self.store.active)]
        shared: dict[str, Any] = {"op": "check", "bag": {}, "tools": tools, "servers": servers, "test": self.test, "soft": True, "name": "Check afterwards"}
        plan.add("Save a restore point", {"op": "save_point", "store": self.store, "name": f"Before updating everything, {datetime.now():%B %-d}", "notes": plan.notes, "strict": True})
        plan.add(f"Note what works now: {len(tools)} command{'s' if len(tools) != 1 else ''} and {len(servers)} server{'s' if len(servers) != 1 else ''}", {**shared, "when": "before"})
        undo = part.undo
        for op in part.ops:
            op["bag"] = shared["bag"]                        # so that the check afterwards knows which updates never got anywhere
        plan.absorb(part, soft=True)
        plan.undo = undo
        plan.add("Check that those still work. A command that no longer works goes back to the version it had, where that is possible", {**shared, "when": "after"})
        return plan

    def _not_routine(self, p: dict[str, Any], hit: dict[str, Any]) -> str | None:
        """Why this update is something to look at first. The same answer for every button that promises to take only low-risk ones."""
        return safe_updates.why_not(p, hit) or (self._newly_risky(p) if p["kind"] == "skill" else self._drags(p))

    def _along(self, p: dict[str, Any]) -> list[dict[str, Any]]:
        """Homebrew also updates what needs a package and what that package needs, when there is a newer version of those."""
        if p.get("manager") != "brew":
            return []
        return [t for t in self.store.tools if t["manager"] == "brew" and t["id"] != p["id"] and t.get("outdated") and not t.get("held") and (t["name"] in (p.get("needed_by") or ()) or p["name"] in (t.get("needed_by") or ()))]

    def _drags(self, p: dict[str, Any]) -> str | None:
        """Why updating this is not low-risk: something that is left out would get a newer version with it."""
        if p.get("manager") == "apt":
            look = macapps.simulate(["install", "--only-upgrade", p["ref"]])
            if look["error"]:
                return f"apt can’t do this now: {look['error']}"
            for name in sorted({*look["add"], *look["newer"]} - {p["ref"]}):
                if reason := macapps.kept_back(name):
                    return f"apt would update {name} along with it. {reason}"
        for t in self._along(p):
            if reason := safe_updates.why_not(t, self.store.update_for(t) or {"latest": t.get("latest")}):
                return f"Homebrew would update {t['name']} along with it, and that one is left out. {reason}"
        return None

    def _newly_risky(self, p: dict[str, Any]) -> str | None:
        """Whether a skill's new version does something worth a look that your copy does not do."""
        try:
            new, old = vet.folder(p["name"], self.newer_skill(p["id"])[2]), vet.folder(p["name"], Path(os.path.realpath(p["path"])))
        except (ActionError, OSError) as error:
            return str(error)
        for name in sorted(vet.SKIP - {".git"}):             # programs in these folders are not looked through
            if (fresh := vet.unseen(self.newer_skill(p["id"])[2], name)) and fresh != vet.unseen(Path(os.path.realpath(p["path"])), name):
                return f"Look at this one yourself. It has other programs than before in {name}, which can’t be looked through here"
        for name in sorted({row["text"] for row in new["unread"]} & {row["text"] for row in old["unread"]}):          # too long to be looked through, so all that is certain is whether it is the same
            if updates.same_file(Path(os.path.realpath(p["path"])) / name, self.newer_skill(p["id"])[2] / name) is not True:
                return f"Look at this one yourself. {name} is too long to be looked through here, and it changed"
        for part, words in (("look", "is different:"), ("reads", "reads"), ("runs", "does more:"), ("connects", "connects to"), ("unread", "has a file that can’t be looked through:")):
            known = {row["text"] for row in old[part]}
            if fresh := next((row["text"] for row in new[part] if row["text"] not in known), None):
                return f"Look at this one yourself. Its new version {words} {fresh[0].lower() + fresh[1:] if part in ('look', 'runs') else fresh}"
        return None

    def _culprit(self, chosen: list[dict[str, Any]]) -> tuple[dict[str, Any], str] | None:
        for p in chosen:
            try:
                self.update({"ids": [p["id"]], "routine": True})
            except ActionError as error:
                return p, str(error)
        return None

    # -------------------------------------------------------- fix it for me
    def repair(self, request: dict[str, Any]) -> Plan:
        return repair.plan(self, request)

    def _newest(self, p: dict[str, Any], hit: dict[str, Any]) -> dict[str, Any]:
        """uv and pipx always take the newest version, so when the check was a while ago, look which one that is now."""
        if p["manager"] not in ("uv", "pipx") or time.time() - self.store.times.get("updates", 0) <= 3600:
            return hit
        when, latest = self.looked.get(p["id"], (0, None))
        if time.time() - when > 600:
            try:
                latest = updates.latest_version(p["manager"], p.get("ref") or p["name"])
            except Exception:  # noqa: BLE001 - then the version from the last check has to do
                latest = None
            self.looked[p["id"]] = time.time(), latest
        return {**hit, "latest": latest or hit["latest"]}

    def _update_tool(self, plan: Plan, p: dict[str, Any], hit: dict[str, Any], several: bool, *, routine: bool = False) -> str:
        if macapps.running(p) if p["kind"] == "macapp" else p.get("policy") == "SKIP_IF_RUNNING" and updates.running(p):
            raise ActionError(f"{p.get('title') or p['name']} is running, or the panel can’t tell whether it is. Quit it first, then update it")
        plan.refresh, plan.only = ("tools", "ai"), {GROUP_OF[p["manager"]], *({"macapp"} if p["kind"] == "macapp" else ()), *(plan.only or set())}
        back = updates.previous(p)
        hit = self._newest(p, hit)
        if routine and (reason := safe_updates.rule(p, hit)):          # what counts is the version it would get now
            raise ActionError(reason)
        along = self._along(p)
        if held := next((t for t in along if t["lock"]), None):
            raise ActionError(f"Homebrew would also update {held['name']}, which can’t be changed here. {held['lock']}")
        quiet = [q for q in (p, *along) if q["kind"] == "macapp" or q.get("policy") == "SKIP_IF_RUNNING"]          # looked at once more right before it starts
        if awake := next((t for t in quiet if t is not p and updates.running(t)), None):
            raise ActionError(f"Homebrew would also update {awake['name']}, which is running. Quit it first")
        for t in along:
            if safe_updates.is_service(t):
                plan.warn(f"Homebrew will also update {t['name']}, which runs in the background as a service. Its data can depend on the version, so make a backup of it first.")
        plan.aims[p["id"]] = hit["latest"]
        if p["manager"] in ("npm", "pnpm", "bun", "uv", "pipx", "cargo") and (reason := scan_tools.not_public(p)):          # it can have changed since the list was made
            raise ActionError(f"{p['name']}: {reason}")
        if p.get("injected"):
            plan.warn(f"You added {join(p['injected'][:6])} to {p['name']}. The update keeps {'that' if len(p['injected']) == 1 else 'those'}, but Undo puts {p['name']} back without {'it' if len(p['injected']) == 1 else 'them'}.")
        if p.get("rule"):
            plan.warn(f"{p['name']} was installed with the version rule {p['rule']}. Updating drops that rule.")
        name = p.get("title") or p["name"]
        plan.add((f"Update {name} from {p['version']} to {hit['latest']}" + ("" if p["manager"] == "cli" else f" with {scan_tools.LABEL[p['manager']]}")) if hit["latest"] else f"Let {name} look for a newer version and install it. It has {p['version'] or 'an unknown version'} now", plan.command(updates.command(p, hit["latest"]), undo=back, soft=several, idle=quiet, **({"newest": (p["manager"], p.get("ref") or p["name"], hit["latest"])} if p["manager"] in ("uv", "pipx") and hit["latest"] else {})))
        users = next((i.get("usedBy") for i in self.store.public()["items"] if any(q["id"] == p["id"] for q in i["placements"])), None) or []
        if users:
            plan.warn(f"{join(sorted({u['name'] for u in users}))} {'runs' if len(users) == 1 else 'run'} on {p['name']}, and will use the new version the next time {'it starts' if len(users) == 1 else 'they start'}.")
        if p["manager"] in ("brew", "cask"):
            plan.warn("Homebrew may also update packages that these need. It keeps the old versions on disk until you run brew cleanup.")
        return "older" if back else "none"

    def update_pip(self, request: dict[str, Any]) -> Plan:
        """Packages someone added to a shared copy of Python with pip."""
        place = next((p for p in self.store.managers.get("pip", []) if p["id"] == request.get("place")), None)
        rows = [r for r in (place or {}).get("packages", []) if r["name"] in (request.get("names") or [])]
        if not place or not rows or not place.get("python"):
            raise ActionError("Choose at least one package")
        own = str(place["id"]).startswith("~")
        if own and os.path.realpath((scan_tools.output([place["python"], "-m", "site", "--user-site"], 30) or "").strip() or "/") != os.path.realpath(P.expand(place["id"])):
            raise ActionError(f"{place['python']} keeps your own packages in another folder now than {place['id']}, so an update would end up there. Nothing was changed")
        plan = Plan(f"Update {rows[0]['name']} in {place['name']}" if len(rows) == 1 else f"Update {len(rows)} packages in {place['name']}", refresh=("tools",), only={"python"})
        base = [place["python"], "-m", "pip", "install", "--no-input", *(["--user"] if own else []), *(["--break-system-packages"] if system.LINUX or place["python"].startswith(f"{system.BREW}/") else [])]
        for row in rows:
            hit = self.store.updates.get(f"pip:{place['id']}:{row['name']}")
            if row["lock"] or not hit or hit.get("have") != row["version"] or not PACKAGE["uv"].match(row["name"]):
                raise ActionError(f"{row['name']} can’t be updated here. {row['lock'] or 'Check for updates again'}")
            plan.add(f"Update {row['name']} from {row['version']} to {hit['latest']}", plan.command([*base, f"{row['name']}=={hit['latest']}"], undo=[*base, f"{row['name']}=={row['version']}"], soft=len(rows) > 1, there=partial(_pip_has, place["python"], row["name"], hit["latest"]), notes=plan.notes))
        plan.undo = "older"
        plan.warn("Everything in this copy of Python shares these packages, so a newer one can break a script that expects the old one. If something stops working, use Undo.")
        return plan

    def clear_npx(self, request: dict[str, Any]) -> Plan:
        """Take away copies npx kept. It downloads them again when they are needed."""
        rows = [d for d in self.store.managers.get("npx", []) if d["id"] in (request.get("ids") or [])]
        if not rows:
            raise ActionError("Choose at least one download")
        plan = Plan(f"Clear {len(rows)} npx download{'s' if len(rows) != 1 else ''}", refresh=("tools",), only=set())
        for row in rows:
            if row["lock"] or not re.fullmatch(r"[0-9a-f]{8,40}", row["id"]):
                raise ActionError(f"{row['name']} can’t be cleared here. {row['lock'] or ''}")
            if subprocess.run(["/usr/bin/pgrep", "-f", f"_npx/{row['id']}"], capture_output=True, timeout=10).returncode != 1:
                plan.warn(f"{row['name']} {row['version'] or ''} is left out, because something is running from it right now.")
                continue
            plan.add(f"Delete the kept copy of {row['name']} {row['version'] or ''}", plan.command(["npm", "--cache", str(P.expand(".npm")), "cache", "npx", "rm", row["id"]], busy=f"_npx/{row['id']}"))
        plan.undo = "again"
        return plan

    def _keep_npm(self, plan: Plan, chosen: list[dict[str, Any]]) -> None:
        """Homebrew's Node brings its own npm and puts it over a newer one, also when Node is updated because another package needs it."""
        node = next((t for t in self.store.tools if t["manager"] == "brew" and t["name"] == "node"), None)
        if not node or not {p["name"] for p in chosen if p.get("manager") == "brew"} & {"node", *(node.get("needed_by") or [])}:
            return
        have = scan_tools.npm_version()
        if have:
            plan.add(f"If that puts npm back to an older version, install npm {have} again",
                     {**plan.command([*INSTALL["npm"], f"npm@{have}"]), "op": "keep_npm", "version": have, "soft": True})
            plan.only = {GROUP_OF["npm"], *(plan.only or set())}

    def _update_plugin(self, plan: Plan, p: dict[str, Any], hit: dict[str, Any], several: bool) -> str:
        plan.add(f"Update the {p['name']} plugin from {p['version']} to {hit['latest']}. A copy of the old one is kept", *_part(p["id"], {"op": "backup", "path": p["path"], "soft": several},
                 plan.command(["claude", "plugin", "update", p["plugin"], "-s", p.get("plugin_scope") or "user"], cwd=p["project"], soft=several)))
        plan.warn(f"Plugins can add skills, hooks and servers that run on your {system.COMPUTER}. Updates can change them.")
        return "none"

    def newer_skill(self, placement_id: str) -> tuple[dict[str, Any], dict[str, Any], Path]:
        p = self._placements([placement_id])[0]
        hit = self.store.update_for(p)
        folder = updates.staged_skill(hit) if hit and hit.get("inside") else None
        if not hit or not folder:
            raise ActionError(f"The newer copy of {p['name']} could not be downloaded. Check for updates again")
        return p, hit, folder

    def _update_skill(self, plan: Plan, p: dict[str, Any], hit: dict[str, Any]) -> str:
        folder, first = self.newer_skill(p["id"])[2], len(plan.ops)
        if "mine" not in hit:
            raise ActionError(f"{p['name']} was looked up by an earlier version of the panel. Check for updates again")
        if not hit.get("edited") and updates.tree_hash(p["path"]) != hit["mine"]:          # an edit since the check
            raise ActionError(f"You changed your copy of {p['name']} since the last check. Check for updates again")
        self._replace(plan, p, folder, f"the newer version from {p.get('source') or 'its source'}")
        if hit.get("edited"):
            plan.warn(f"You have changed your copy of {p['name']}. Updating replaces it; your version moves to the backup folder.")
        elif hit.get("unsure"):
            plan.warn(f"It is not on record how {p['name']} was when it was installed, so the panel can’t tell whether you changed it. Your copy moves to the backup folder.")
        lock = P.expand(".agents/.skill-lock.json")
        record = get_entry(self._config(str(lock)), ["skills"], p["name"]) if lock.exists() else None
        now = datetime.now(timezone.utc)
        if isinstance(record, dict) and "/.agents/skills/" in p["path"]:
            plan.ops.append({"op": "config", "file": str(lock), "keys": ["skills"], "name": p["name"],
                             "value": {**record, "skillFolderHash": hit["tree"], "updatedAt": now.isoformat(timespec="milliseconds").replace("+00:00", "Z")}})
        origin = get_entry(self._config(str(P.state / "origins.json")), [], P.tilde(p["path"]))
        if isinstance(origin, dict):
            plan.ops.append({"op": "origin", "path": p["path"], "record": {**origin, "path": hit["inside"], "hash": hit["tree"], "date": now.date().isoformat()}})
        elif isinstance(record, dict) and "/.agents/skills/" not in p["path"] and p.get("url") and not p.get("link"):          # the skills CLI put it straight here, and its list only knows the version from before
            plan.ops.append({"op": "origin", "path": p["path"], "record": {"source": p.get("source"), "url": p["url"], "branch": p.get("branch"), "path": hit["inside"], "hash": hit["tree"], "date": now.date().isoformat()}})
        plan.ops[first:] = _part(p["id"], *plan.ops[first:])
        return "full"

    def _replace(self, plan: Plan, p: dict[str, Any], source: Path, what: str) -> None:
        """Swap one copy for another, keeping the old one."""
        root = Path(os.path.realpath(source))
        outside = next((f for f in root.rglob("*") if f.is_symlink() and not inside(os.path.realpath(f), root)), None)
        if outside:
            raise ActionError(f"The new copy has a link to a file outside its own folder ({outside.name}), so it won’t be used")
        path = Path(os.path.realpath(os.path.dirname(p["path"]))) / os.path.basename(p["path"])
        _check_removable(path)
        plan.add(f"Move {show(path)} to the backup folder and put {what} in its place", *_part(p["id"], {"op": "stash", "path": str(path), "was": _mark(path)}, {"op": "copy", "src": str(root), "path": str(path)}))
        if p["project"]:
            plan.projects.add(p["project"])

    # -------------------------------------------------------- one copy everywhere
    def align(self, request: dict[str, Any]) -> Plan:
        keep, chosen = self._placements([request.get("id")])[0], self._placements(request.get("ids"))
        if keep["kind"] not in ("skill", "agent", "command", "rule") or keep["status"] not in ("ok", "off"):
            raise ActionError(f"{keep['name']} can’t be copied over others")
        plan, done = Plan(f"Use one version of {keep['name']}"), {os.path.realpath(keep["path"])}
        for p in chosen:
            if (p["kind"], p["name"]) != (keep["kind"], keep["name"]):
                raise ActionError("Those are not copies of the same thing")
            real = os.path.realpath(p["path"])
            if real in done or compare.same(keep["path"], p["path"]):
                continue
            done.add(real)
            if p["lock"]:
                raise ActionError(f"{show(p['path'])} can’t be changed here. {p['lock']}")
            if p.get("link"):
                raise ActionError(f"{show(p['path'])} is a link. Choose the copy it points to instead")
            self._replace(plan, p, Path(keep["path"]), f"the version from {show(keep['path'])}")
            if keep["kind"] == "skill":
                self._new_source(plan, p, _origins().get(P.tilde(os.path.realpath(keep["path"]))))
        if not plan.ops:
            raise ActionError("Those copies are already the same")
        self._restart_note(plan, chosen)
        return plan

    def _source_back(self, plan: Plan, item: dict[str, Any], path: Path, project: str | None, point: dict[str, Any]) -> None:
        """Where a skill comes from goes back with its files. Otherwise it would get its next update from the one that was in its place."""
        came, whole, listed = table(item.get("came")), points.came_from(item), Path(project) / "skills-lock.json" if project else P.expand(".agents/.skill-lock.json")
        record = whole and {**whole, "date": str(point["time"])[:10]}
        origin = _origins().get(P.tilde(path))
        entry = get_entry(self._config(str(listed)), ["skills"], path.name) if "/.agents/skills/" in str(path) and listed.exists() else None
        here = {str(r[k]) for r in (origin, entry) if isinstance(r, dict) for k in ("url", "sourceUrl", "source") if r.get(k)}
        same = bool(here) and str(came.get("url") or came.get("source") or "") in here
        if same and whole and not isinstance(origin, dict) and isinstance(entry, dict):          # the list of the skills CLI also says which branch and folder
            same = (entry.get("ref") or entry.get("branch") or None, os.path.dirname(str(entry.get("skillPath") or "")) or None) == (whole["branch"] or None, whole["path"] or None)
        if same:
            if record and isinstance(origin, dict):
                plan.ops.append({"op": "origin", "path": str(path), "record": record})
            if whole and isinstance(entry, dict) and entry.get("skillFolderHash") not in (None, whole["hash"]):
                plan.ops.append({"op": "config", "file": str(listed), "keys": ["skills"], "name": path.name, "value": {**entry, "skillFolderHash": whole["hash"]}})
        elif here or record:
            self._new_source(plan, {"id": item["key"], "path": str(path), "project": project, "name": path.name}, record)
            if here and not came and not point.get("sources"):
                plan.warn(f"This restore point does not say where {item['name']} came from, so the panel won’t look for updates of it any more. Install it again if you want those.")

    def _new_source(self, plan: Plan, p: dict[str, Any], origin: Any) -> None:
        """Another skill is in this place now, so what was on record about where the old one came from no longer fits."""
        path, ops = os.path.join(os.path.realpath(os.path.dirname(p["path"])), os.path.basename(p["path"])), []
        if isinstance(origin, dict):
            ops.append({"op": "origin", "path": path, "record": origin})
        elif P.tilde(path) in _origins():
            ops.append({"op": "forget", "path": path})
        listed = Path(p["project"]) / "skills-lock.json" if p["project"] else P.expand(".agents/.skill-lock.json")
        if "/.agents/skills/" in path and listed.exists() and get_entry(self._config(str(listed)), ["skills"], p["name"]) is not None:
            ops.append({"op": "config", "file": str(listed), "keys": ["skills"], "name": p["name"], "remove": True})
        plan.ops += _part(p["id"], *ops)

    # -------------------------------------------------------- setups
    def apply_setup(self, request: dict[str, Any]) -> Plan:
        setup = self.store.setups.get(str(request.get("setup")))
        if not setup:
            raise ActionError("That setup no longer exists")
        targets = []
        for target in request.get("targets") or []:
            app = BY_ID.get(str(target.get("app")))
            if app and target.get("project"):
                targets.append(target)
        if not targets:
            raise ActionError("Choose a project and at least one app")
        plan = Plan(f"Add {setup['name']} to {os.path.basename(str(targets[0]['project']).rstrip('/'))}")
        for item in setup["items"]:
            source = resolve(item, self.store.active)
            if not source or guard.by_name(source["lock"]):
                plan.warn(f"{item['name']} is left out: {source['lock'] if source else 'it is no longer on this ' + system.COMPUTER}.")
                continue
            can = [t for t in targets if (BY_ID[t["app"]].project_skills if item["kind"] == "skill" else BY_ID[t["app"]].project_mcp)]
            if item["kind"] == "mcp":
                try:
                    server = self._portable(source)
                except ActionError as error:
                    plan.warn(f"{item['name']} is left out: {str(error)[0].lower() + str(error)[1:]}.")
                    continue
                can = [t for t in can if server["transport"] in BY_ID[t["app"]].transports]
            left = [BY_ID[t["app"]].name for t in targets if t not in can]
            if left:
                plan.warn(f"{join(left)} can’t take {item['name']} in a project.")
            if not can:
                continue
            chosen = self._targets({"targets": can}, item["kind"])
            if item["kind"] == "skill":
                self._put_skill(plan, source["name"], Path(os.path.realpath(source["path"])), chosen, link=False, master_in_place=False)
            else:
                self._put_mcp(plan, source["name"], server, chosen, dropped=source["mcp"].get("other") or [])
        return plan

    # -------------------------------------------------------- weekly check-up
    def checkup(self, request: dict[str, Any]) -> Plan:
        if not request.get("on"):
            if not checkup.schedule():
                raise ActionError("The weekly check-up is already off")
            plan = Plan("Turn the weekly check-up off")
            plan.add(f"Take it off your {system.COMPUTER}’s schedule", {"op": "schedule", "job": None})
            return plan
        day, hour = request.get("day"), request.get("hour")
        if day not in range(7) or hour not in range(24):
            raise ActionError("Choose a day and a time")
        plan = Plan("Turn the weekly check-up on" if not checkup.schedule() else "Change the weekly check-up")
        clock = f"{hour % 12 or 12} {'AM' if hour < 12 else 'PM'}"
        plan.add(f"Check every {checkup.DAYS[day]} at {clock}, {'or the next time you sign in' if system.LINUX else 'or when your Mac next wakes up'}", {"op": "schedule", "job": checkup.job(day, hour).decode()})
        plan.warn("It looks for updates, exposed keys and servers that don’t work, and starts each of your servers for a moment to test it. It never installs, updates or removes anything.")
        if system.LINUX:
            return plan
        plan.warn("macOS shows a note that a background item was added, and may ask whether Mac Control Panel can send notifications. Choose Allow, or it has no way to tell you.")
        return plan

    # -------------------------------------------------------- disk space
    def clear_space(self, request: dict[str, Any]) -> Plan:
        """Only places `diskspace` knows, and only what comes back by itself or is a leftover."""
        rows = self.disk.find(list(request.get("ids") or []))
        if not rows:
            raise ActionError("Choose at least one line")
        plan, ids = Plan("Clear disk space", refresh=()), []
        several = len(rows) > 1
        for row in rows:
            key, size = row["id"], f"{row['name']} ({'up to ' if row['size'] else ''}{diskspace.human(row['size'] or 0)})"
            if row["why"]:
                raise ActionError(f"{row['name']} can’t be cleared here. {row['why']}")
            if key in diskspace.CACHES:
                busy = diskspace.CACHES[key][4]
                if diskspace.in_use(busy):
                    plan.warn(f"{row['name']} is left out, because something is using it right now.")
                    continue
                places = [str(P.expand(p)) for p in row["paths"]]
                if not all(diskspace.may_clear(p) and diskspace.belongs(key, p) for p in places):
                    raise ActionError(f"{row['name']} is not where it was when it was measured. Measure again")
                command = diskspace.command(key, places)
                plan.add(f"Clear {size}", *([{**plan.command(command, soft=several, busy=busy), "clears": places, "marks": [_mark(p) for p in places]}] if command else [{"op": "clear", "path": p, "was": _mark(p), "busy": busy, "soft": several} for p in places]))
            elif key.startswith("project:"):
                modules = diskspace.idle_modules(key[8:])
                if key[8:] not in self.store.projects or not modules:
                    raise ActionError(f"{row['name']} was worked on since it was measured. Measure again")
                if diskspace.runs_from(key[8:], self.store.active):
                    raise ActionError(f"One of your servers, or something that is running now, uses {row['name']}, so its packages stay")
                plan.add(f"Delete the downloaded packages of {size}: {show(modules)}", {"op": "clear", "path": str(modules), "was": _mark(modules), "whole": True, "store": self.store, "soft": several})
            elif key == "npx":
                part = self.clear_npx({"ids": row["ids"]})
                plan.absorb(part, soft=True)
            elif key == "undo":
                plan.add(f"Delete {size} for good", {"op": "drop_kept", "ids": [i for i in self.disk.old_undo() if i in row.get("ids", ())], "activity": self.activity})
            else:
                command = {"docker-build": ["docker", "builder", "prune", "-f"], "apt": ["pkexec", "/usr/bin/apt-get", "clean"]}.get(key)
                if key == "docker-build" and not diskspace.docker_is_here():
                    raise ActionError("Docker does not work on this computer right now. Measure again")
                if key == "snaps":
                    for name, revision in [s for s in diskspace.old_snaps(self.store.tools) if " ".join(s) in row.get("ids", ())]:
                        plan.add(f"Remove the old version {revision} of {name}", plan.command(["pkexec", "/usr/bin/snap", "remove", name, f"--revision={revision}"], soft=True))
                elif key in ("docker-loose", "simulators"):
                    if not row.get("ids"):
                        raise ActionError(f"{row['name']}: it is not known which ones. Measure again")
                    if key == "simulators":
                        plan.warn("If the iOS version of these phones comes back later, for example because you switch to another Xcode, they would work again. The apps in them and what those saved go for good.")
                    plan.add(f"Remove {size}", {"op": "remove_images" if key == "docker-loose" else "remove_simulators", "name": row["name"], "ids": row["ids"], "soft": several})
                elif command:
                    plan.add(f"Clear {size}", plan.command(command, soft=several, **({"still": diskspace.docker_moved} if key == "docker-build" else {})))
            ids.append(key)
        if not plan.ops:
            raise ActionError("Everything you ticked is in use right now. Try again later")
        again = all(r["group"] == "again" for r in rows if r["id"] in ids)
        if not again:
            plan.warn("This is deleted for good: it does not go to the backup folder, because then it would not free any space.")
        plan.undo, plan.cleared = "again" if again else "none", (self.disk, [r for r in rows if r["id"] in ids])
        return plan

    # -------------------------------------------------------- one project
    def _project(self, request: dict[str, Any]) -> dict[str, Any]:
        project = self.care.find(str(request.get("id")))
        if not project:
            raise ActionError("That project is not in the list any more. Check your projects again")
        return project

    def project_update(self, request: dict[str, Any]) -> Plan:
        """New versions on a copy of the project. What comes out is a branch, and nothing the person has open changes."""
        project, mode = self._project(request), "fixes" if request.get("mode") == "fixes" else "small"
        kept = self.care.data["kept"].get(project["id"])
        if kept and kept["state"] == "ready":
            raise ActionError("There is an update ready for this project already. Put it in or throw it away first")
        only = request.get("parts")
        ask = [p for p in project["parts"] if project_update.wanted(p, mode) and (not isinstance(only, list) or p["id"] in only)]
        parts = [p for p in ask if not project_update.cannot(project, p)]
        if not parts:
            raise ActionError(project_update.cannot(project, ask[0]) if ask else "There is nothing to update in this project")  # type: ignore[arg-type]
        if projects.git(project["path"], "rev-parse", "HEAD") != project["head"]:
            raise ActionError("The project changed since it was checked. Check it again first")
        count, name, tested = sum(len(project_update.wanted(p, mode)) for p in parts), project["name"], [p for p in parts if p["tests"]]
        fenced = bool(project_update.fence_kind())           # asked once, so that what is said here and what is held to later are the same
        plan = Plan(f"Update {name}" if mode == "small" else f"Security updates for {name}", refresh=())
        plan.stop = threading.Event()
        plan.add(f"Make a separate copy of {name}, as it was last committed on {project['branch']}", {"op": "project_update", "project": project["id"], "mode": mode, "parts": [p["id"] for p in parts], "head": project["head"], "fenced": fenced, "described": project_update.described(project, [p["id"] for p in parts]), "stop": plan.stop, "care": self.care, "told": plan.told})
        plan.steps += [*(["Run its tests there as it is now"] if tested else []), f"Update {count} package{'s' if count != 1 else ''} there, and what they need themselves, as far as the project’s own rules allow. Versions that are only a few days old are left out where the tool can do that",
                       "Run its tests again. If they fail and did not before, nothing is kept" if tested else "See whether everything still installs",
                       f"Keep the result as a new branch in the project. {project['branch']} and your files stay as they are until you put it in"]
        plan.commands += [line for p in parts for line in project_update.commands(p, mode, project["path"])]
        if not tested:
            plan.warn("This project has no tests that the panel can run. So nobody can tell whether it still works with the newer versions, and it can break without anyone noticing at first. Try the project yourself after you put the update in.")
        elif len(tested) < len(parts):
            plan.warn("These parts have no tests, so nobody can tell whether they still work: " + join([p["dir"] if p["dir"] != "." else p["file"] for p in parts if not p["tests"]][:6]) + ".")
        if not fenced:
            plan.warn("This computer has nothing to fence the tests in" + (" (the package bubblewrap)" if system.LINUX else "") + ", so they run with the same access as you have. They run without your settings and keys, but they can reach the internet and your files.".replace("the tests in", "the tests in" if tested else "the project’s own programs in"))
        if project["changed"]:
            plan.warn(f"You have {project['changed']} changed file{'s' if project['changed'] != 1 else ''} that {'are' if project['changed'] != 1 else 'is'} not committed. They stay as they are, and are not part of the copy.")
        if project["behind"]:
            plan.warn("GitHub has newer code for this project. Get that first if you can, or the update is made for the older code.")
        if project["mine"] is False:
            plan.warn("You have no commits of your own in this project, so it is probably someone else’s. They usually update its packages themselves: getting their newest code is better.")
        return plan

    def project_use(self, request: dict[str, Any]) -> Plan:
        project = self._project(request)
        kept = self.care.data["kept"].get(project["id"])
        if not kept or kept["state"] != "ready":
            raise ActionError("There is no update ready for this project")
        if why := project_update.why_not_use(kept):
            raise ActionError(why)
        plan = Plan(f"Put the update in {project['name']}", refresh=())
        plan.add(f"Move {kept['on']} on to the version with the {len(kept['moved'])} newer package{'s' if len(kept['moved']) != 1 else ''}", {"op": "project_use", "project": project["id"], "commit": kept["commit"], "care": self.care, "told": plan.told})
        plan.steps.append(f"This changes {join(kept['files'][:4])}{' and more' if len(kept['files']) > 4 else ''}. Nothing goes to GitHub")
        if kept["proof"] != "passed":
            plan.warn("Nobody has checked that the project still works with these versions. " + " ".join(s["said"] + "." for s in kept["said"] if s["proof"] != "passed")[:600])
        if big := project_update.big_steps(kept):
            plan.warn(f"{join(big[:6])}{' and others' if len(big) > 6 else ''} {'make' if len(big) != 1 else 'makes'} a big step, to a new first number. That can change how {'they work' if len(big) != 1 else 'it works'}, so try the project after this.")
        plan.warn("The packages that are installed in the project’s folder are still the old ones. They change the next time the project is installed.")
        return plan

    def project_drop(self, request: dict[str, Any]) -> Plan:
        project = self._project(request)
        kept = self.care.data["kept"].get(project["id"])
        if not kept or kept["state"] != "ready":
            raise ActionError("There is no update to throw away")
        plan = Plan(f"Throw away the update for {project['name']}", refresh=())
        plan.add(f"Delete the branch {kept['branch']}. The project itself does not change", {"op": "project_drop", "project": project["id"], "commit": kept["commit"], "care": self.care})
        return plan

    # -------------------------------------------------------- the panel itself
    def self_update(self, request: dict[str, Any]) -> Plan:
        found = selfupdate.public()
        version, sha = found["latest"], selfupdate.last().get("sha")
        if not version or version != request.get("version"):
            raise ActionError("There is no newer version of the panel on record. Check for updates again")
        plan = Plan(f"Update {system.NAME} to {version}", refresh=())
        plan.add(f"Download version {version} from the project’s private GitHub page, and check that it is genuine: its fingerprint has to be the one GitHub has on record", {"op": "self_update", "version": version, "sha": sha})
        plan.steps.append("Try it out on a copy of your data. If it does not start, nothing changes")
        plan.steps.append(f"Switch to it and restart the panel, which takes a few seconds. Version {__version__} stays here, and comes back by itself if the new one fails")
        plan.restart = version
        return plan

    # -------------------------------------------------------- restore points
    def restore(self, request: dict[str, Any]) -> Plan:
        """Go back to a restore point, for the differences that were ticked."""
        try:
            point = points.read(str(request.get("point")))
            wanted = set(request.get("rows") or [])
            every = points.compare(point, self.store)
            rows = [r for r in every if r["key"] in wanted]
            if not rows:
                raise ActionError("Tick at least one thing to put back")
            typed = {str(k): v for k, v in (request.get("keys") or {}).items() if isinstance(v, str) and v}
            need = points.missing_keys([r["item"] for r in rows if r["state"] != "added" and not r["lock"]], point, points.ticked(every, wanted))
            for key_id, info in need.items():
                if key_id not in typed:
                    raise ActionError(f"{info['name']}{' for ' + join(info['where'][:3]) if info['where'] else ''} is not on this {system.COMPUTER}. Type it in, or untick what needs it")
                VAULT.learn(info["name"], typed[key_id], always=True)
            for r in rows if need else ():                   # whether what was typed fits, while it can still be typed again
                for file in r["item"].get("files", ()) if r["state"] != "added" and not r["lock"] else ():
                    if file.get("fill"):
                        name = os.path.basename(file["rel"] or r["item"]["path"])
                        own = {i["name"]: i["entry"] for i in point["items"] if i["type"] == "mcp" and i["path"] == r["item"]["path"] and i["name"] in points.ticked(every, wanted).get(r["item"]["path"], ())}
                        _filled_file(points.trimmed(r["item"], points.told_apart(r["item"], own)) if points.table_of(r["item"]) else points.blob(file["blob"]).read_text(encoding="utf-8"), name, typed)
        except points.PointError as error:
            raise ActionError(str(error)) from error
        except OSError as error:
            raise ActionError(f"A saved copy in this restore point can’t be read ({error.strerror})") from error
        other = None if points.from_here(point, self.store.machine) else str(point["machine"].get("name") or "another computer")
        plan = Plan(f"Copy from {other}" if other else f"Go back to {point['name']}")
        plan.add("Save a restore point of how things are now", {"op": "save_point", "store": self.store, "name": (f"Before copying from {other}" if other else f"Before going back to {point['name']}")[:80], "notes": plan.notes})
        if need:                                         # only once this is confirmed, so that a typing mistake can still be put right
            plan.add(f"Keep the key{'s' if len(need) != 1 else ''} you typed in your {system.COMPUTER}’s {system.KEYSTORE}", {"op": "keep_keys", "name": "Keep what you typed", "keys": {k: typed[k] for k in need}})
        first = len(plan.ops)
        plan.point = point["id"], {r["key"] for r in rows if not r["lock"]}
        order = {"settings": 0, "skill": 1, "agent": 1, "command": 1, "rule": 1, "mcp": 3, "plugin": 4, "extension": 5, "tool": 6}
        extra: list[Any] = []
        whole = {r["item"]["path"] for r in rows if r["item"]["type"] == "settings" and not r["lock"]}          # servers in these files go along with them, in one step
        fresh = {r["item"]["path"] for r in rows if r["item"]["type"] == "settings" and not r["lock"] and r["state"] == "missing"}          # and with a file that is written anew, which plugins are on as well
        for row in sorted(rows, key=lambda r: (order[r["item"]["type"]], "link" in r["item"])):
            item = row["item"]
            if row["lock"]:
                plan.warn(f"{item['name']} is left as it is: {row['lock']}.")
            elif item["type"] == "mcp" and item["path"] in whole or item["type"] == "plugin" and not item.get("project") and row["state"] == "changed" and item.get("app") in {_SWITCHED_IN.get(p) for p in fresh}:
                continue
            elif row["state"] == "added":
                extra.append(row["place"])
            else:
                part = Plan("")
                if item["type"] == "settings" and (points.table_of(item) or points.switches(item)):
                    self._restore_settings(part, row, [r for r in every if r["item"]["type"] == "mcp" and r["item"]["path"] == item["path"]] if points.table_of(item) else [], wanted,
                                           [r for r in every if r["item"]["type"] == "plugin" and not r["item"].get("project") and r["item"].get("app") == _SWITCHED_IN.get(item["path"]) and r["state"] == "changed"] if row["state"] == "missing" else [], points.unlisted(item, point))
                else:
                    self._restore_one(part, row, point)
                part.ops = _part(row["key"], *part.ops)
                plan.absorb(part, soft=True)
        if extra:
            for start in range(0, len(extra), 200):
                plan.absorb(self.remove({"ids": extra[start:start + 200]}), soft=True)
            plan.type_name = plan.type_name and "restore"
        if len(plan.ops) == first:
            raise ActionError(plan.warnings[0] if plan.warnings else "There is nothing to put back")
        if other:                                        # nothing goes back here: it comes from another computer
            plan.steps = [re.sub(r"^Put (.+?) back in (.+)$", r"Copy \1 into \2", re.sub(r"^Put (.+) back$", r"Copy \1", step)) for step in plan.steps]
        plan.undo = "some" if any(op["op"] in ("run", "apt") for op in plan.ops) else "full"
        return plan

    def _restore_settings(self, plan: Plan, row: dict[str, Any], servers: list[dict[str, Any]], wanted: set[str], plugins: list[dict[str, Any]], unlisted: dict[str, Any]) -> None:
        """A settings file that holds servers too. Those have ticks of their own: only the ticked ones change, and any other stays the way it is at that moment."""
        item, where, change = row["item"], row["item"]["path"], {}
        plan.add(f"Put {where} back")
        for other in servers:
            i, name = other["item"], other["item"]["name"]
            if other["key"] in wanted and not other["lock"]:
                change[name] = None if other["state"] == "added" else i["entry"]
                plan.steps.append(f"Take “{name}” out of {where}" if other["state"] == "added" else f"Put “{name}” back in {where}")
            elif row["state"] == "missing" and other["lock"]:          # nobody can tick it, and without its file it would be lost
                change[name] = i["entry"]
                plan.steps.append(f"“{name}” comes back with {where}: it is protected, so it has no tick of its own")
            else:
                plan.steps.append(f"Leave “{name}” out of {where}, as it is now" if other["state"] == "missing" else f"Keep “{name}” in {where} as it is now")
        there = _servers_at(P.expand(where), points.table_of(item))
        for name, entry in unlisted.items():
            if name not in there:                            # nobody could tick it, and it would be left out without a word
                change[name] = entry
                plan.steps.append(f"“{name}” comes back with {where}: it was only added right before the restore point was made, so it has no tick of its own")
        if row["state"] != "missing":
            own = [word for word, there in (("servers", points.table_of(item)), ("plugins", points.switches(item))) if there]
            plan.warn(f"The whole of {where} goes back, including changes other apps made to it since. Its {join(own)} only change where you ticked them.")
        for other in plugins:
            on = "on" if other["item"].get("enabled") else "off"
            plan.steps.append(f"Turn the {other['item']['name']} plugin {on}, as it was then" if other["key"] in wanted else f"Leave the {other['item']['name']} plugin as it is now")
        file, key = (item.get("files") or [{}])[0], points.table_of(item)
        if not file.get("blob"):
            raise ActionError(f"The saved copy of {where} is not there any more")
        plan.ops.append({"op": "settings", "path": str(P.expand(where)), "key": key, "keep": points.switches(item), "src": str(points.blob(file["blob"])), "blob": file["blob"], "fill": bool(file.get("fill")), "mode": file.get("mode"), "set": change, "without": sorted(r["item"]["ref"] for r in plugins if r["key"] not in wanted),
                         "only": sorted(name for name, entry in change.items() if entry is not None)})

    def _restore_one(self, plan: Plan, row: dict[str, Any], point: dict[str, Any]) -> None:
        item, missing = row["item"], row["state"] == "missing"
        kind, name = item["type"], item["name"]
        project = str(P.expand(item["project"])) if item.get("project") else None
        plan.projects |= {project} if project else set()
        where = item.get("path")
        if kind in (*points.FILES, "settings"):
            path = P.expand(where)
            if kind != "settings":
                _check_removable(path)
            was_link, is_link = "link" in item, path.is_symlink()
            if kind != "settings" and os.path.lexists(path) and (was_link or is_link):
                plan.ops.append({"op": "stash", "path": str(path)})
                missing = True
            if was_link:
                leads = points.target(item)
                plan.add(f"Link {where} to {show(os.path.normpath(os.path.join(path.parent, leads)))} again", {"op": "link", "path": str(path), "target": leads})
                if not os.path.exists(os.path.join(path.parent, leads)):
                    plan.warn(f"{name} is only a link to {show(os.path.normpath(os.path.join(path.parent, leads)))}, and that is not on this {system.COMPUTER}. Put that back as well, or the link leads nowhere.")
                return
            write, remove = (item.get("files", []), []) if missing else points.changed_files(item)
            files = [{k: r[k] for k in ("rel", "link", "mode", "fill") if k in r} | ({"src": str(points.blob(r["blob"])), "blob": r["blob"]} if "blob" in r else {}) for r in write]
            plan.add(f"Put {where} back" + ("" if missing or kind != "skill" else f" as it was: {len(write)} file{'s' if len(write) != 1 else ''} written, {len(remove)} taken away"),
                     {"op": "sync", "path": str(path), "files": files, "remove": remove})
            if kind == "skill":                              # what is on record is about the one that is here now, and that can be another one
                self._source_back(plan, item, path, project, point)
            if missing and item.get("left_out"):
                plan.warn(f"{name} had parts that a restore point leaves out, such as downloaded packages and very large files ({', '.join(item['left_out'][:3])}). Run its setup again.")
            if kind == "settings" and not missing:
                plan.warn(f"The whole of {where} goes back, including changes other apps made to it since.")
        elif kind == "mcp":
            real = [str(P.expand(k)) if k == "~" or k.startswith("~/") else k for k in item["keys"]]
            plan.add(f"Put “{name}” back in {where}" + (f" for {os.path.basename(project)}" if project else ""), {**self._mcp_op(str(P.expand(where)), real, name, item["entry"]), "fill": True})
        elif kind == "plugin":
            app = BY_ID[item["app"]]
            if not missing:
                plan.absorb(self.toggle({"id": row["place"], "on": bool(item.get("enabled"))}))
            elif app.plugin_cli == "claude":
                market, source = item["ref"].partition("@")[2], point["marketplaces"].get(item["ref"].partition("@")[2])
                known = points.marketplaces()
                if market not in known:
                    address = str((source or {}).get("repo") or (source or {}).get("url") or "")
                    if not re.fullmatch(r"[\w.-]+/[\w.-]+|https://[\w./~+-]+", address):
                        raise ActionError(f"{name} can’t be put back: its marketplace {market} is not on record")
                    plan.add(f"Add the {market} marketplace from {address} to Claude Code", plan.command(["claude", "plugin", "marketplace", "add", address]))
                scope = ["-s", "user" if not project else str(item.get("scope") or "project")]
                plan.add(f"Install the {name} plugin in {app.name}", plan.command(["claude", "plugin", "install", item["ref"], *scope], cwd=project, undo=["claude", "plugin", "uninstall", item["ref"], *scope, "--keep-data"], here=partial(_has_plugin, "claude", item["ref"], project)))
                if item.get("enabled") is False:
                    plan.add(f"Switch {name} off, as it was then", plan.command(["claude", "plugin", "disable", item["ref"], *scope], cwd=project))
            elif app.plugin_cli == "codex":
                plan.add(f"Install the {name} plugin in {app.name}", plan.command(["codex", "plugin", "add", item["ref"]], undo=["codex", "plugin", "remove", item["ref"]], here=partial(_has_plugin, "codex", item["ref"])))
                if item.get("enabled") is False:
                    plan.add(f"Switch {name} off, as it was then", {"op": "config", "file": str(P.expand(".codex/config.toml")), "keys": ["plugins", item["ref"]], "name": "enabled", "value": False, "late": True})          # the installer writes this entry itself, just before
            else:
                plan.warn(f"Install the {name} plugin from inside {app.name}.")
        elif kind == "extension":
            cli = self._extension_cli(BY_ID[item["app"]])
            plan.add(f"Install {name} in {BY_ID[item['app']].name}", plan.command([cli, "--install-extension", item["ref"]], undo=[cli, "--uninstall-extension", item["ref"]], here=partial(_has_extension, BY_ID[item["app"]], item["ref"])))
        else:
            self._restore_tool(plan, row)

    def _restore_tool(self, plan: Plan, row: dict[str, Any]) -> None:
        item = row["item"]
        manager, ref, version = item["manager"], item["ref"], str(item.get("version") or "")
        if item.get("elsewhere") or row.get("place") and (self.store.find(row["place"]) or {}).get("from_git"):
            plan.warn(f"{item['name']} is left out: it was installed from a folder or an address of your own, and the public package with that name can be somebody else’s. Install it again the way you did then.")
            return
        if not PACKAGE[manager].match(ref) or not re.fullmatch(r"[\w.+!~-]*", version) or not which(INSTALL[manager][0]):
            plan.warn(f"{item['name']} is left out: {scan_tools.LABEL[manager]} is not on this {system.COMPUTER} or its name is not one the panel accepts.")
            return
        if row["state"] != "version" and (reason := guard.never(manager, ref)):
            plan.warn(f"{item['name']} is left out: {reason}.")
            return
        plan.refresh, plan.only = ("tools", "ai"), {GROUP_OF[manager], *({"macapp"} if manager == "cask" else ())}
        if row["state"] == "version":
            now = self._placements([row["place"]])[0]
            if not (argv := updates.previous({**now, "version": version})):
                plan.warn(f"{item['name']} is left out: the panel does not know how to install version {version} of it.")
                return
            plan.add(f"Go back to {item['name']} {version} from {now['version']}", plan.command(argv, undo=updates.previous(now)))
            return
        if manager in UBUNTU:
            try:
                part = self._install_ubuntu(manager, ref)
            except ActionError as error:
                plan.warn(f"{item['name']} is left out: {error}.")
                return
            part.steps = [f"Install {item['name']} with {scan_tools.LABEL[manager]} (its current version)"]
            plan.absorb(part)
            return
        spec = {"npm": f"{ref}@{version}", "pnpm": f"{ref}@{version}", "bun": f"{ref}@{version}", "uv": f"{ref}=={version}", "pipx": f"{ref}=={version}"}.get(manager, ref) if version else ref
        argv = [*INSTALL[manager], spec, *(["--version", version] if manager in ("cargo", "dotnet") and version else [])]
        plan.add(f"Install {item['name']} with {scan_tools.LABEL[manager]}" + (" (its current version)" if manager in ("brew", "cask") else f" {version}"),
                 plan.command(argv, undo=[*UNINSTALL[manager], re.sub(r"\[.*\]$", "", ref)], here=partial(scan_tools.present, manager, ref)))
        if manager in ("uv", "pipx", "cargo") and not item.get("public"):          # saved by a version of the panel that did not write that down
            plan.warn(f"This restore point does not say where {item['name']} came from. If you installed it from a folder or an address of your own, untick it: the public package with that name can be somebody else’s.")
        if added := [str(a)[:80] for a in item.get("added") or [] if isinstance(a, str)]:
            plan.warn(f"You had added {join(added[:6])} to {item['name']}. It comes back without {'that' if len(added) == 1 else 'those'}, so add {'it' if len(added) == 1 else 'them'} again if something is missing.")

    # -------------------------------------------------------- safety fixes
    def pin(self, request: dict[str, Any]) -> Plan:
        """Tie a server that downloads "whatever is newest" to the version that is newest today."""
        p = self._placements([request.get("id")])[0]
        if p["lock"]:
            raise ActionError(p["lock"])
        entry = self.server_entry(p)
        found = package(canonical(entry))
        if not found or not found["manager"]:
            raise ActionError("The panel can’t tell which version this server should stay on")
        info = lookup(found["manager"], found["name"])
        if not info or not info.get("version"):
            raise ActionError(f"The current version of {found['name']} could not be looked up. Try again later")
        new, index = json.loads(json.dumps(entry)), found["index"]
        words = new["command"] if isinstance(new["command"], list) else new["args"]
        index += 1 if isinstance(new["command"], list) else 0
        old = str(words[index])
        extras = re.search(r"\[[^\]]*\]", old)
        words[index] = f"{found['name']}@{info['version']}" if found["manager"] == "npm" else f"{found['name']}{extras.group(0) if extras and extras.group(0) not in found['name'] else ''}=={info['version']}"
        if found["manager"] == "uv" and "--from" not in words and "--spec" not in words:
            words[index] = f"{found['name']}@{info['version']}"
        plan = Plan(f"Keep {p['name']} on one version")
        plan.add(f"Change {old} to {words[index]} in {show(p['path'])}", self._mcp_op(p["path"], p["keys"], p["name"], new, was=entry))
        plan.warn("It won’t get fixes or new features until you change the version yourself.")
        if p["project"]:
            plan.projects.add(p["project"])
        self._restart_note(plan, [p])
        return plan

    def protect(self, request: dict[str, Any]) -> Plan:
        p = self._placements([request.get("id")])[0]
        if not (p.get("risks") or {}).get("open") or not inside(os.path.realpath(p["path"]), P.home):
            raise ActionError("Other accounts can’t read that file")
        if reason := scan_ai.file_lock(p["path"], None) or (p["lock"] if guard.by_name(p["lock"]) or p["lock"] in guard.LOCKED.values() else None):
            raise ActionError(f"{show(p['path'])} can’t be changed here. {reason}")
        plan = Plan(f"Make {os.path.basename(p['path'])} private")
        plan.add(f"Let only your account read {show(p['path'])}", {"op": "mode", "path": os.path.realpath(p["path"]), "mode": 0o600})
        plan.projects |= {p["project"]} if p["project"] else set()
        return plan

    # -------------------------------------------------------- undo
    def undo(self, request: dict[str, Any]) -> Plan:
        entry = self.activity.read(str(request.get("id")))
        if not entry or not entry.get("undo") or entry.get("undone"):
            raise ActionError("There is nothing left to undo for that")
        plan = Plan(f"Undo: {entry['title']}", refresh=tuple(entry.get("refresh") or ("ai",)), only=set(entry["only"]) if entry.get("only") else None)
        plan.projects, plan.left = set(entry.get("projects") or []), _print(entry["undo"])
        words = {"relink": "Put back the link {path}", "restore": "Move {path} back", "unlink": "Remove the link {path}", "stash": "Move {path} to the backup folder",
                 "settings": "Put the earlier {path} back", "forget": "Forget where {path} came from", "mode": "Give {path} its earlier permissions back", "sync": "Put the earlier files of {path} back", "schedule": "Put the weekly check-up back the way it was", "self_back": "Go back to version {version} of the panel and restart it", "stash_app": "Move {path} to the backup folder", "restore_app": "Move {path} back", "stash_cli": "Move {path} to the backup folder", "restore_cli": "Move {path} back",
                 "project_out": "Take the update out of {path} again", "project_unkeep": "Delete the branch with the update. {path} itself does not change", "project_back": "Put the branch with the update back in {path}"}
        looked = set()
        for op in reversed(entry["undo"]):
            if "left" in op and (at := (op["file"], *op["keys"], op["name"])) not in looked:
                looked.add(at)
                try:
                    now = _print(get_entry(load(op["file"]), op["keys"], op["name"]))
                except ConfigError:
                    now = op["left"]
                if now != op["left"] and now is not None:
                    plan.warn(f"“{op['name']}” in {show(op['file'])} was changed again after this. Undo {'takes that newer version out' if op.get('remove') else 'puts the earlier one in its place'}.")
            op = self._look_first(plan, op)
            if op["op"] == "run":
                self._opposite(plan, op)
            elif op["op"] == "apt":
                names = op["allow"] or op["check"][1:]
                op = {**op, "idle": self._apt_again(plan, names, bool(op["allow"]))}
                if not op["allow"]:                          # it can bring other packages than it had, and the rules can be other ones by now
                    look = self._apt_check(["install", *names], [])
                    self._apt_along(look, set(names))
                    if more := sorted({*look["add"], *look["newer"]} - set(names)):
                        plan.warn(f"apt also installs or updates {len(more)} other package{'s' if len(more) != 1 else ''} for this: {', '.join(more[:8])}{'…' if len(more) > 8 else ''}.")
                    op["along"] = more
                plan.command(op["argv"])
                plan.add(f"Uninstall {join(names)} with apt. Ubuntu asks for your password" if op["allow"] else f"Install {join(names)} again with apt. Ubuntu asks for your password", op)
                plan.undo = "none"
            elif op["op"] in ("config", "claude_mcp"):
                plan.add(f"{'Take' if op.get('remove') else 'Put'} “{op['name']}” {'out of' if op.get('remove') else 'back in'} {show(op['file'])}", op)
            elif op["op"] in ("forget", "origin"):
                plan.ops.append(op)
            else:
                op = {**op, "care": self.care} if op["op"].startswith("project_") else op
                plan.add(words[op["op"]].format(path=show(op.get("path", "")), version=op.get("version")), op)
                if op["op"] == "self_back":
                    plan.restart = op["version"]
        for op in plan.ops:                                      # an earlier try can have been cut off right after a step and before that was written down
            op |= {"undoing": True, "notes": plan.notes} | ({"calm": True} if op.get("remove") is True else {})
        plan.undoes = entry["id"]
        return plan

    def _apt_again(self, plan: Plan, names: list[str], away: bool) -> list[dict[str, Any]]:
        """The rules of now for an Undo with apt, and what must not be running when it starts."""
        listed = lambda: [t for t in self.store.tools if t.get("manager") == "apt" and t.get("ref") in names]  # noqa: E731
        rows = listed()
        if away and {*names} - {t["ref"] for t in rows}:     # installed after this panel looked, so nobody knows yet whether it is open
            self.store.refresh("tools", only={"apt", "macapp"})
            rows, plan.type_name = listed(), names[0]
        for name in names:
            if reason := next((t["lock"] for t in rows if t["ref"] == name and t["lock"]), None) or (guard.LOCKED.get(guard.policy(f"apt:{name}", name, "package", None)) if away else guard.never("apt", name)):
                raise ActionError(f"{name} can’t be changed here. {reason}")
        if not away:
            return []
        for p in rows:
            if p["kind"] == "macapp" and macapps.running(p):
                raise ActionError(f"{p['name']} is open. Quit it first")
            if users := self._users(p):
                plan.warn(f"{join(users)} {'runs' if len(users) == 1 else 'run'} on {p['name']} and will stop working.")
            plan.type_name = p["name"]
        return [p for p in rows if p["kind"] == "macapp"]

    def _look_first(self, plan: Plan, op: dict[str, Any]) -> dict[str, Any]:
        """Whether what an Undo is about is still what the change left behind."""
        path = op.get("path")
        if op["op"] in ("stash", "unlink", "restore", "sync", "link", "copy") and (row := next((p for p in self.store.active if p["kind"] in points.FILES and p["path"] == str(path)), None)) and row["lock"]:          # protected since
            raise ActionError(f"{row['name']} in {show(path)} can’t be changed here. {row['lock']}")
        if not op.get("real") and (op["op"] in ("settings", "sync") or op["op"] == "config" and op.get("created")) and os.path.islink(op.get("file") or path):          # saved by a version that did not write down where it led
            raise ActionError(f"{show(op.get('file') or path)} is a link now, and it is not on record whether it was one then. Undo would change the file it leads to, so do that by hand")
        if op["op"] == "restore" and "bytes" not in op and Path(op["src"]).is_dir() and any(f.is_file() and not f.is_symlink() and not f.stat().st_size for f in Path(op["src"]).rglob("SKILL.md")):          # the same: nobody wrote down how much was in it
            raise ActionError(f"The saved copy of {show(path)} is damaged: its SKILL.md is empty. What is there now stays")
        if op["op"] in ("config", "claude_mcp", "settings", "sync") and op.get("real") and os.path.realpath(op.get("file") or path) != op["real"]:
            raise ActionError(f"{show(op.get('file') or path)} is a link to something else now, so Undo would change that instead. Take the link away first if you want to go back")
        if op["op"] in ("config", "claude_mcp"):
            op = self._look_at_entry(plan, op)
        if op["op"] == "stash_app" and op.get("app") and macapps.running(op["app"]):
            raise ActionError(f"{op['app']['name']} is open. Quit it first")
        if op["op"] == "mode" and op.get("now") is None:          # saved by a version of the panel that did not write down which file it was
            raise ActionError(f"It is not on record whether {show(path)} is still the same file, so its permissions stay as they are")
        if op["op"] in ("stash", "stash_app", "stash_cli") and op.get("was") and os.path.lexists(path) and not _is(path, op["was"]):
            if not os.path.isfile(path) or os.path.islink(path) or op["op"] != "stash":
                raise ActionError(f"{show(path)} was replaced by something else after this, so Undo would take that away. Remove it yourself first if you want to go back")
            plan.warn(f"{show(path)} was changed again after this. That newer version moves to the backup folder.")
            op["was"] = _mark(path)
        if op["op"] == "sync" and any(_sign(_place(Path(path), rel)) != sign for rel, sign in (op.get("after") or {}).items()):
            if reason := points.would_undo(Path(path), _kept_text(next((r for r in op["files"] if not r["rel"]), {}))):
                raise ActionError(f"{show(path)} was changed again after this and can’t go back now. {reason}")
            plan.warn(f"{show(path)} was changed again after this. Undo puts the earlier files in its place; the newer ones move to the backup folder.")
        if op["op"] == "settings":
            now = _servers_at(path, op.get("key"))
            if _sha(read_raw(path) or "") != op.get("unchanged"):
                for name in list(op.get("set") or ()):
                    if isinstance(now.get(name), dict) and (reason := scan_ai.entry_lock(name, now[name], path, None)):          # the name can belong to another server by now
                        plan.warn(f"“{name}” stays in {show(path)} as it is. {reason}")
                        op = {**op, "set": {k: v for k, v in op["set"].items() if k != name}}
                if op.get("blob") is not None and (reason := points.would_undo(Path(path), _kept_text(op))):
                    raise ActionError(f"{show(path)} was changed again after this and can’t go back now. {reason}")
                if op.get("blob") is None and not op.get("set") and os.path.exists(path):          # which of its settings came from this change can't be told any more
                    raise ActionError(f"{show(path)} was not there before this change, and it was changed again since. Undo would take the newer settings away too. Remove the file yourself if you don’t need them")
                plan.warn(f"{show(path)} was changed again after this. Servers that were added since stay, and " + ("its other settings stay as they are now." if op.get("blob") is None else "its other settings go back."))
        return op

    def _look_at_entry(self, plan: Plan, op: dict[str, Any]) -> dict[str, Any]:
        """The same for one entry of a settings file: it can be another server by now, or one that is protected."""
        try:
            data = load(op["file"])
        except ConfigError:
            return op
        now = get_entry(data, op["keys"], op["name"])
        project = op["keys"][1] if op["keys"][0] == "projects" and len(op["keys"]) > 1 else None
        if isinstance(now, dict) and any(k in now for k in ("command", "url", "serverUrl", "httpUrl")) and (reason := scan_ai.entry_lock(op["name"], now, op["file"], project)):
            raise ActionError(f"“{op['name']}” in {show(op['file'])} can’t be changed here. {reason}")
        switch = "within" in op or op["name"] in ("enabled", "disabled") and len(op["keys"]) > 1          # an earlier version did not write down which server it belonged to
        server = get_entry(data, op["keys"][:-1], op["keys"][-1]) if switch else None
        if isinstance(server, dict) and any(k in server for k in ("command", "url", "serverUrl", "httpUrl")) and (reason := scan_ai.entry_lock(op["keys"][-1], server, op["file"], project)):          # the name can belong to another server by now
            raise ActionError(f"“{op['keys'][-1]}” in {show(op['file'])} can’t be changed here. {reason}")
        if "within" not in op:
            return op
        if server is None:
            raise ActionError(f"“{op['keys'][-1]}” is not in {show(op['file'])} any more, so there is nothing to switch back")
        if _print(server) != op["within"]:
            plan.warn(f"“{op['keys'][-1]}” in {show(op['file'])} was changed again after this. Undo only switches it back, and the rest of it stays as it is now.")
        return {**op, "within": _print(server)}

    def _opposite(self, plan: Plan, op: dict[str, Any]) -> None:
        """The opposite of a command. Installing and uninstalling follow the same rules as when somebody asks for that now."""
        argv = list(op["argv"])
        what = _package_in(argv)
        plan.undo = "none"
        if not what:
            known = next((t for t in [*self.store.tools, *self.store.active] if t.get("lock") and {str(t.get(k)).lower() for k in ("name", "ref", "extension", "plugin") if t.get(k)} & {w.lower() for w in argv[1:]}
                          and (t.get("manager") == os.path.basename(argv[0]) or t["kind"] in ("extension", "plugin"))), None)
            if known:
                raise ActionError(f"{known['name']} can’t be changed here. {known['lock']}")
            plan.add("Run the opposite command", plan.command(argv, cwd=op.get("cwd")))
            return
        does, manager, name, version = what
        here = next((t for t in self.store.tools if t["manager"] == manager and _plain(manager, name) in (_plain(manager, t["name"]), _plain(manager, t.get("ref") or ""))), None)
        if does == "install":
            if reason := guard.never(manager, name):
                raise ActionError(f"{name} can’t be installed again here. {reason}")
            if here and here.get("lock") and (reason := updates.blocked(here)):          # npm can go back to another version, only not go away
                raise ActionError(f"{name} can’t be changed here. {reason}")
            plan.add(f"Install {name}{f' {version}' if version else ''} again with {scan_tools.LABEL[manager]}", plan.command(argv, cwd=op.get("cwd"), there=partial(scan_tools.present, manager, name), notes=plan.notes))
            if here and version and here.get("version") != version:
                plan.expect[here["id"]], plan.aims[here["id"]] = (here["name"], here.get("version")), version
            return
        if not here and scan_tools.present(manager, name) is not False:
            raise ActionError(f"{name} is not on the list yet. Press Rescan, and then try again")
        if not here:
            plan.add(f"{name} is not installed any more, so there is nothing to uninstall", {"op": "nothing"})
            return
        if here.get("lock"):
            raise ActionError(f"{name} can’t be uninstalled here. {here['lock']}")
        if needed := here.get("needed_by"):
            raise ActionError(f"{name} is needed by {join(needed[:6])}{' and others' if len(needed) > 6 else ''} by now, so it stays")
        app = here if here["kind"] == "macapp" else next((t for t in self.store.tools if t["kind"] == "macapp" and t["manager"] == "cask" and t.get("ref") == here.get("ref")), None)
        if app and macapps.running(app):
            raise ActionError(f"{app['name']} is open. Quit it first")
        if users := self._users(here):
            if word := guard.protected(*users):
                raise ActionError(f"{word} runs on {name}, and {guard.kept(word)}")
            plan.warn(f"{join(users)} {'runs' if len(users) == 1 else 'run'} on {name} and will stop working.")
        plan.type_name, plan.expect[here["id"]] = name, (here["name"], None)
        plan.add(f"Uninstall {name} with {scan_tools.LABEL[manager]}", plan.command(argv, cwd=op.get("cwd"), **({"app": app} if app else {})))


def _has_extension(app: App, extension: str) -> bool:
    folder = P.expand(app.extensions or "nowhere")
    return folder.is_dir() and any(re.match(rf"{re.escape(extension.lower())}-\d", f.name.lower()) and f.is_dir() for f in folder.iterdir())


def _has_plugin(cli: str, ref: str, project: str | None = None) -> bool:
    """`project` is for a plugin that is only installed there."""
    try:
        if cli == "codex":
            name, _, market = ref.partition("@")          # its files count: a line about it can be in the settings without them
            return any(f.is_dir() and not f.name.startswith(".") for f in P.expand(f".codex/plugins/cache/{market}/{name}").glob("*"))
        rows = get_entry(load(P.expand(".claude/plugins/installed_plugins.json")), ["plugins"], ref)
    except ConfigError:
        return False
    return any(isinstance(r, dict) and (r.get("projectPath") or None) == project for r in rows) if isinstance(rows, list) else rows is not None


def _plain(manager: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", re.sub(r"\[.*\]$", "", str(name))).lower() if manager in ("uv", "pipx") else str(name).lower() if manager == "dotnet" else str(name)


def _package_in(argv: list[str]) -> tuple[str, str, str, str | None] | None:
    """What a saved command does: install or uninstall, with which installer, what, and which version."""
    for does, table in (("uninstall", UNINSTALL), ("install", INSTALL)):
        for manager, words in sorted(table.items(), key=lambda t: -len(t[1])):
            if argv[:len(words)] == words or manager == "cask" and argv[:3] == words[:3]:
                rest = [w for w in argv[len(words):] if not w.startswith("-")]
                if len(rest) >= 1 and (len(rest) == 1 or manager in ("uv", "cargo", "dotnet")):
                    name = re.sub(r"(?<=.)@[^/]*$", "", rest[0]) if manager in ("npm", "pnpm", "bun") else re.sub(r"(\[.*\])?(==.*)?$", "", rest[0]) if manager in ("uv", "pipx") else rest[0]
                    version = argv[argv.index("--version") + 1] if "--version" in argv[:-1] else re.sub(r"^(==|@)", "", re.sub(r"^\[.*?\]", "", rest[0][len(name):])) or None
                    return does, manager, name, version
    return None


def _same_offer(manager: str, rows: list[tuple[dict[str, Any], str]]) -> str | None:
    """Snap and Flatpak take the newest version there is at that moment. Why that is not the one that was shown, or None when it is."""
    places = [p for p, _ in rows]
    try:
        now = (macapps.snap_updates if manager == "snap" else macapps.flatpak_updates)(places)  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - an answer nobody can read is no answer
        return "It could not be looked up again right before the update"
    return next((f"There is another version of {p['name']} by now" if p["id"] in now else f"There is no update for {p['name']} any more, so it probably updated itself" for p, latest in rows if (now.get(p["id"]) or {}).get("latest") != latest), None)


def _pip_has(python: str, name: str, version: str) -> bool:
    look = "import sys, site, sysconfig, importlib.metadata as m; print(next((d.version for d in m.distributions(name=sys.argv[1], path=[site.getusersitepackages(), *sysconfig.get_paths().values(), *sys.path])), ''))"
    return (scan_tools.output([python, "-I", "-c", look, name], 30) or "").strip() == version          # -I leaves out a person's own packages, so their folder is named here


def _skill_docs(base: Path, most: int = 20_000) -> list[Path]:
    """Every SKILL.md in a folder. Folders that are only in iCloud are left out, because looking in them would download them."""
    out, seen = [], 0
    for folder, folders, names in os.walk(base):
        seen += 1
        if seen > most:
            raise ActionError("That folder is too big to look through. Choose the folder the skills are in")
        folders[:] = [f for f in folders if f not in (".git", "node_modules") and not is_dataless(os.path.join(folder, f))]
        out += [Path(folder, "SKILL.md")] if "SKILL.md" in names else []
    return sorted(out)[:500]


def lookup(manager: str, name: str) -> dict[str, str] | None:
    """Facts about a package from its registry. {} means it does not exist, None means the lookup failed."""
    bare = re.sub(r"(?<=.)@[^/]*$", "", name) if manager in ("npm", "pnpm", "bun") else re.sub(r"(\[.*\])?(==.*)?$", "", name)
    try:
        if manager in ("brew", "cask"):
            done = subprocess.run([which("brew") or "brew", "info", "--json=v2", "--cask" if manager == "cask" else "--formula", name], capture_output=True, text=True,
                                  timeout=60, env=scan_tools.env(), stdin=subprocess.DEVNULL)
            if done.returncode:
                return {} if "No available" in done.stderr or "unavailable" in done.stderr.lower() else None
            data = json.loads(done.stdout)
            hit = (data["casks"] if manager == "cask" else data["formulae"])[0]
            version = hit["version"] if manager == "cask" else hit["versions"]["stable"]
            return {"name": hit["token"] if manager == "cask" else hit["name"], "version": version, "desc": hit.get("desc") or "", "home": hit.get("homepage") or ""}
        url = {"npm": f"https://registry.npmjs.org/{quote(bare, safe='@')}/latest", "uv": f"https://pypi.org/pypi/{quote(bare)}/json",
               "cargo": f"https://crates.io/api/v1/crates/{quote(bare)}"}
        url |= {"pnpm": url["npm"], "bun": url["npm"], "pipx": url["uv"]}
        if manager not in url:
            return None
        with urlopen(Request(url[manager], headers={"User-Agent": "mac-control-panel"}), timeout=20) as reply:
            data = json.load(reply)
        info = data.get("info") or data.get("crate") or data
        return {"name": info.get("name") or bare, "version": info.get("version") or info.get("max_stable_version") or "", "desc": (info.get("summary") or info.get("description") or "")[:300],
                "home": info.get("homepage") or info.get("home_page") or info.get("project_url") or ""}
    except Exception as error:  # noqa: BLE001 - a lookup is only a courtesy
        return {} if getattr(error, "code", None) == 404 else None


def _own_place(path: Path, project: str | None) -> None:
    """Stop when a folder or file on the way is a link to somewhere everybody uses: a change for one project would then be one for all of them."""
    real = os.path.realpath(path)
    if project and not inside(real, os.path.realpath(project)):
        raise ActionError(f"In {os.path.basename(project)}, {os.path.relpath(path, project)} is a link to {show(real)}, which other projects or apps can use too. Nothing is put there for one project")
    if not inside(real, P.home):
        raise ActionError(f"{show(path)} is a link to {show(real)}, outside your home folder, so the panel leaves it alone")


def _check_removable(path: Path) -> None:
    """Last line of defence: only a named thing inside a known kind of folder, never a whole collection."""
    parts = path.parts
    ok = inside(path, P.home) and any(part in parts[:-1] for part in ("skills", "agents", "commands", "rules", "prompts", "plugins")) \
        and not str(path).startswith(str(P.backups)) and path.name not in ("skills", "agents", "commands", "rules", "prompts", "plugins", "synced")
    if not ok:
        raise ActionError(f"{show(path)} is not somewhere this panel removes things from")


# ==================================================================== running
_going: set[str] = set()                                         # changes that are running in this process


def _cut_off(entry: dict[str, Any]) -> bool:
    """Whether a change still counts as running although the panel that ran it is gone, as after a crash or a power cut."""
    if entry.get("status") != "running" or entry["id"] in _going:
        return False
    pid = entry.get("pid")
    if not isinstance(pid, int) or pid == os.getpid():
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except OSError:
        pass
    said = read_text(f"/proc/{pid}/cmdline") if system.LINUX else scan_tools.output(["/bin/ps", "-p", str(pid), "-o", "command="], 10)          # after a restart of the computer the number can belong to something else
    return bool(said and said.strip()) and "control_panel" not in str(said)


def _begun(reverse: dict[str, Any]) -> bool:
    """For the step a crash came in the middle of: whether there is something to put back."""
    kind, path = reverse["op"], reverse.get("path")
    if kind in ("restore", "restore_app", "restore_cli"):
        return os.path.lexists(reverse["src"]) and not os.path.lexists(path)
    if kind == "relink":
        return not os.path.lexists(path)
    if kind in ("unlink", "stash", "stash_app", "stash_cli"):
        if os.path.lexists(path):                                # with "yet", what was being made had not got its place, so somebody else put this one there
            return not reverse.get("yet") and (not reverse.get("was") or _is(path, reverse["was"]))
        return any(os.path.isdir(m) for m in reverse.get("made") or ())
    if kind == "project_back":
        return projects._branch_is_there({**reverse["kept"], "state": "ready"}) is False
    if kind == "project_out":
        return bool(reverse.get("commit")) and projects.git(path, "rev-parse", "HEAD") == reverse["commit"]
    if kind == "settings":
        try:
            return _sha(read_raw(path) or "") == reverse["unchanged"]
        except ConfigError:
            return False
    if kind in ("config", "claude_mcp"):
        try:
            return _print(get_entry(load(reverse["file"]), reverse["keys"], reverse["name"])) != _print(reverse.get("value"))
        except ConfigError:
            return False
    return True                                                  # files go back one by one, and writing one that had not changed yet does no harm


class Activity:
    """One private folder per change: what was done, what was moved, and how to reverse it."""

    def path(self, entry_id: str) -> Path:
        if not re.fullmatch(r"[0-9T-]+-[0-9a-f]{6}", entry_id):
            raise ActionError("Unknown entry")
        return P.backups / entry_id

    def read(self, entry_id: str, *, ahead: bool = False) -> dict[str, Any] | None:
        """`ahead` leaves the step that was begun last as it was written down."""
        try:
            entry = json.loads((self.path(entry_id) / "entry.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if entry.get("ahead") and not ahead and _cut_off(entry):               # the panel stopped in the middle of a step, so that one has to go back as well
            step = entry.pop("ahead")
            entry["undo"] += [step] if _begun(step) else []
        return entry

    def write(self, entry: dict[str, Any]) -> None:
        folder = private_dir(self.path(entry["id"]))
        tmp = spare(folder / "entry.json")
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as handle:
            json.dump(entry, handle, indent=1, ensure_ascii=False)
            handle.flush()
            os.fsync(handle.fileno())                            # a power cut right after this must not leave an empty list of what to put back
        os.replace(tmp, folder / "entry.json")

    def new(self, plan: Plan) -> dict[str, Any]:
        private_dir(P.backups)
        now = datetime.now()                          # with thousandths, so that two changes in one second keep their order
        entry_id = f"{now:%Y%m%dT%H%M%S}-{now.microsecond // 1000:03}{secrets.token_hex(2)[:3]}"
        entry = {"id": entry_id, "time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "title": plan.title, "steps": plan.steps, "status": "running", "pid": os.getpid(),
                 "undo": [], "undone": False, "log": [], "refresh": list(plan.refresh), "only": sorted(plan.only) if plan.only else None, "undoes": plan.undoes, "undoKind": plan.undo, "projects": sorted(plan.projects)}
        self.write(entry)
        return entry

    def note(self, title: str, steps: list[str]) -> None:
        """Something that happened without steps to confirm here, so that it can be looked up later."""
        plan = Plan(title, refresh=())
        plan.steps, plan.undo = steps, "none"
        self.write({**self.new(plan), "status": "done"})

    def forget(self, entry_id: str) -> int:
        """Delete what was kept for one change, for good. Gives back how much space that was."""
        entry = self.read(entry_id)
        if not entry:
            raise ActionError("That is no longer in the list")
        if entry["status"] == "running" and not _cut_off(entry):
            raise ActionError("That change is still running")
        folder, before = self.path(entry_id), self.kept(entry_id)
        self.write({**entry, "undo": [], "forgotten": True})     # first, because an Undo with half of the copies would put back half of something
        for part in ("files", "configs"):
            shutil.rmtree(folder / part, ignore_errors=True)
        if (folder / "files").is_dir() or (folder / "configs").is_dir():
            raise ActionError(f"Part of the backup could not be deleted. It is in {show(folder)}")
        return before

    def kept(self, entry_id: str) -> int:
        folders = [f for part in ("files", "configs") if (f := self.path(entry_id) / part).is_dir() and any(f.iterdir())]          # configs are earlier settings files, which can hold keys
        return macapps.size(folders) if folders else 0

    def public(self, limit: int = 100) -> list[dict[str, Any]]:
        """The last changes, and older ones for as long as they can still be undone."""
        out = []
        for number, folder in enumerate(sorted(P.backups.glob("*T*-*"), reverse=True) if P.backups.is_dir() else ()):
            entry = self.read(folder.name)
            if entry and (number < limit or entry.get("undo") and not entry.get("undone")):
                if _cut_off(entry):
                    entry |= {"status": "failed", "log": [*entry.get("log", []), "The panel stopped in the middle of this."]}
                out.append({k: entry.get(k) for k in ("id", "time", "title", "steps", "status", "undone", "log", "undoes", "undoKind", "problems")}
                           | {"canUndo": bool(entry.get("undo")) and not entry.get("undone") and entry["status"] != "running", "folder": show(folder), "kept": (folder / "files").is_dir() or (folder / "configs").is_dir()})
        return VAULT.scrub_data(out)


class Runner:
    def __init__(self, store: Store, activity: Activity) -> None:
        self.store, self.activity = store, activity
        self.plans: dict[str, Plan] = {}
        self.jobs: dict[str, dict[str, Any]] = {}
        self.stops: dict[str, threading.Event] = {}
        self._one_at_a_time = threading.Lock()
        self._lock = threading.Lock()

    def quiet(self) -> threading.Lock:
        """Held while nothing is running."""
        return self._one_at_a_time

    @contextmanager
    def alone(self) -> Iterator[None]:
        """For something short that must not happen while a change is running, such as deleting the copies an Undo is putting back."""
        busy = ActionError("Something is still being changed. Try again when that is done")
        if not self._one_at_a_time.acquire(blocking=False):
            raise busy
        try:
            with only_one(wait=False):
                yield
        except Busy as error:
            raise busy from error
        except NoLock as error:
            raise ActionError(str(error)) from error
        finally:
            self._one_at_a_time.release()

    def remember(self, plan: Plan) -> dict[str, Any]:
        with self._lock:
            self.plans = {k: v for k, v in self.plans.items() if time.time() - v.created < 900}
            self.plans[plan.id] = plan
        return plan.public()

    def start(self, plan_id: str, typed: str | None) -> str:
        with self._lock:
            plan = self.plans.get(plan_id)
            if not plan or time.time() - plan.created > 900:
                raise ActionError("This confirmation has expired. Start again")
            if plan.type_name and (typed or "").strip() != plan.type_name:
                raise ActionError(f"Type {plan.type_name} to confirm")
            del self.plans[plan_id]
        job = {"id": secrets.token_urlsafe(9), "title": plan.title, "status": "waiting", "log": [], "after": plan.after, "canStop": bool(plan.stop)}
        if plan.stop:
            self.stops[job["id"]] = plan.stop
        self.jobs[job["id"]] = job
        threading.Thread(target=self._run, args=(plan, job), daemon=False).start()
        return job["id"]

    def _run(self, plan: Plan, job: dict[str, Any]) -> None:
        try:
            with self._one_at_a_time, only_one(wait=True):
                self._go(plan, job)
        except NoLock as error:                                  # before anything was done
            self.stops.pop(job["id"], None)
            job["log"].append(VAULT.scrub(str(error)))
            job |= {"status": "failed", "canStop": False, "did": 0}

    def _go(self, plan: Plan, job: dict[str, Any]) -> None:
        job["status"] = "running"
        log = lambda text: job["log"].append(VAULT.scrub(text))  # noqa: E731
        entry: dict[str, Any] | None = None
        final = "failed"                      # the job only says so once the list is up to date again
        did, broken, begins = 0, set(), {}    # steps that were done, parts of which one step failed, and with which step each part began
        try:
            entry = self.activity.new(plan)
            job["entry"] = entry["id"]
            _going.add(entry["id"])
            folder = self.activity.path(entry["id"])
            self.store.will_change(changes.touches(plan.ops), plan.title)
            original = self.activity.read(plan.undoes) if plan.undoes else None
            if plan.undoes:
                _still_there(original, plan)
            for number, op in enumerate(plan.ops, 1):
                if op.get("part") in broken:        # it needs the step before it
                    continue
                begins.setdefault(op.get("part") or number, number)
                try:
                    reverse = OPS[op["op"]]({**op, "ahead": self._noting(entry, op.get("part"))}, folder, log)
                    entry.pop("ahead", None)
                    if reverse:                     # a step that can't be written down goes back like one that failed
                        entry["undo"].append({**reverse, "part": op["part"]} if op.get("part") else reverse)
                        entry["log"] = job["log"][-200:]
                        self.activity.write(entry)
                except (ActionError, ConfigError, OSError, subprocess.SubprocessError) as error:
                    ahead = entry.pop("ahead", None)
                    did += op["op"] in ("run", "apt", "keep_npm", "claude_mcp", "clear", "drop_kept", "remove_images", "remove_simulators")          # these can have done something before they failed
                    if half := getattr(error, "reverse", None) or (ahead if ahead and ahead["op"] in ("claude_mcp", "project_out", "project_back") and _begun(ahead) else None):          # it was partly done
                        entry["undo"].append({**half, "part": op["part"]} if op.get("part") else half)
                        did += 1
                        self.activity.write(entry)
                    if op.get("bag") is not None and op.get("for"):
                        op["bag"].setdefault("failed", set()).update(op["for"])
                    if not op.get("soft"):          # one of several separate updates: note it and go on with the rest
                        if self._take_back(entry, op, folder, log) and original:          # those steps are not back after all, so a second try starts with them again
                            self.activity.write({**original, "undo": original["undo"][:len(original["undo"]) - begins[op.get("part") or number] + 1]})
                        raise
                    broken |= {op["part"]} if op.get("part") else set()
                    log(f"This one did not work: {error}")
                    job.setdefault("problems", []).append(VAULT.scrub(f"{' '.join(op['argv']) if op.get('argv') else op.get('name') or show(op.get('path') or '')}: {error}"))
                    entry["problems"] = job["problems"]
                    self._take_back(entry, op, folder, log)
                    continue
                did += op["op"] not in ("save_point", "keep_keys", "check", "nothing")
                if original and number < len(plan.ops):           # an Undo has one step for each it reverses. What is back is back, so a second try goes on from here
                    self.activity.write({**original, "undo": original["undo"][:-number]})
            if plan.undoes:
                done = self.activity.read(plan.undoes)
                if done:
                    self.activity.write({**done, "undone": True})
            final = entry["status"] = "done"
            job["restart"] = plan.restart
        except Exception as error:  # noqa: BLE001 - reported to the person, with what was already done kept for undo
            log(f"Stopped: {error}" if isinstance(error, (ActionError, ConfigError)) else f"Stopped: {type(error).__name__}: {error}")
            if entry:
                entry["status"] = "failed"
                if (ahead := entry.pop("ahead", None)) and _begun(ahead):
                    entry["undo"].append(ahead)
        if entry:
            entry["log"] = job["log"][-200:]
            job["canUndo"], job["did"] = bool(entry["undo"]), did
            try:
                self.activity.write(entry)
            except OSError:
                pass
            _going.discard(entry["id"])
        if plan.told:
            job["told"] = VAULT.scrub_data(plan.told)
        if plan.notes:
            job.setdefault("problems", []).extend(VAULT.scrub_data(plan.notes))
        kinds = {place: (p["kind"], p.get("manager")) for place in plan.expect if (p := self.store.find(place))}
        self.stops.pop(job["id"], None)
        job["canStop"] = False
        job["status"] = "refreshing"
        try:
            self.store.refresh(*plan.refresh, only=plan.only, projects=plan.projects)
            self._confirm(plan, job, entry if final == "done" else None, kinds)
        except Exception as error:  # noqa: BLE001 - whatever goes wrong here, the change itself is over
            log(f"It could not be checked afterwards: {type(error).__name__}")
            job.setdefault("problems", []).append("it could not be checked afterwards, so press Rescan and look for yourself")
        job["status"] = final

    def _noting(self, entry: dict[str, Any], part: str | None) -> Callable[[dict[str, Any]], None]:
        """Lets a step write down how to reverse it before it starts, so that a crash in the middle of it can be undone as well."""
        def note(reverse: dict[str, Any]) -> None:
            entry["ahead"] = {**reverse, "part": part} if part else reverse
            self.activity.write(entry)
        return note

    def _take_back(self, entry: dict[str, Any], op: dict[str, Any], folder: Path, log: Callable[[str], None]) -> bool:
        """One step of a part failed: put back what the steps before it did, so that the part is not left halfway. Whether all of that is back."""
        while op.get("part") and entry["undo"] and entry["undo"][-1].get("part") == op["part"]:
            back = entry["undo"][-1]
            try:
                OPS[back["op"]]({**back, "undoing": True, "rolling": True, "notes": []}, folder, log)
            except (ActionError, ConfigError, OSError, subprocess.SubprocessError) as error:
                log(f"What was already done could not be put back by itself: {error}. Use Undo for that")
                return False
            entry["undo"].pop()
            try:
                self.activity.write(entry)
            except OSError:                                      # a full disk: it is back, and that is what counts
                pass
        return True

    def _confirm(self, plan: Plan, job: dict[str, Any], entry: dict[str, Any] | None, kinds: dict[str, tuple[str, str | None]]) -> None:
        """A command can report success and still leave something behind, so look at the Mac again before saying it is done."""
        if not entry:
            return
        wrong = []
        for place, (name, old) in plan.expect.items():
            now = self.store.find(place)
            if now and old is None:
                wrong.append(f"{name} is still installed")
            if old is None or any(name in p for p in job.get("problems", [])):
                continue
            # The new version can be in another folder, as with plugins, so then it goes by its name.
            now = now or next((p for p in [*self.store.tools, *self.store.active] if p["name"] == name and (p["kind"], p.get("manager")) == kinds.get(place)), None)
            if not now:
                wrong.append(f"{name} can’t be found any more")
            elif not now.get("version"):
                wrong.append(f"{name} does not say which version it is now")
            elif now.get("version") == old and (now.get("manager") != "cask" or now.get("outdated")):          # some apps keep the same number for a small update
                wrong.append(f"{name} is still at version {old}")
            elif (aim := plan.aims.get(place)) and re.match(r"\d", aim) and now["kind"] != "macapp" and updates.newer(aim, now.get("version"), now.get("manager")):
                wrong.append(f"{name} came out at version {now['version']}, not the {aim} that was shown")
            elif aim and re.match(r"\d", aim) and updates.newer(now.get("version"), aim, now.get("manager")):
                job["result"] = f"{job.get('result', '')} {name} came out at version {now['version']}, which is newer than the {aim} that was shown.".strip()
        if plan.retest:
            place, test = plan.retest
            if self.store.find(place):
                result = test(place)
                job["result"] = f"Tested: {'it works again' if result['state'] == 'ok' else 'it is reachable, but wants a sign-in in your app' if result['state'] == 'sign-in' else 'it still does not work'}. {result.get('note') or ''}".strip()
                if result["state"] == "failed":
                    wrong.append(f"it still does not work: {result.get('note') or 'no reason given'}")
        if plan.cleared:
            disk, rows = plan.cleared
            job["result"] = disk.after(rows) + "."
        if plan.point and not entry.get("problems"):
            left = [r["item"]["name"] for r in points.compare(points.read(plan.point[0]), self.store) if r["key"] in plan.point[1]]
            wrong += [f"{name} still differs" for name in left[:10]]
        if wrong:
            job.setdefault("problems", []).extend(wrong)
            entry["problems"] = job["problems"]
            self.activity.write({**(self.activity.read(entry["id"]) or entry), "problems": job["problems"]})


# -------------------------------------------------------- the steps themselves
Log = Callable[[str], None]


def _parents(path: Path, *, make: bool = True) -> list[str]:
    """Make the folders above a new file, and say which ones were not there before, so undo can take them away again."""
    made = [str(p) for p in path.parents if not p.exists()]
    if make:
        path.parent.mkdir(parents=True, exist_ok=True)
    return made


def _sweep(made: list[str] | None) -> None:
    for folder in made or []:
        try:
            os.rmdir(folder)              # only works when it is empty
        except OSError:
            continue


def _ahead(op: dict[str, Any], reverse: dict[str, Any]) -> dict[str, Any]:
    if note := op.get("ahead"):
        note(reverse)
    return reverse


def _is_back(op: dict[str, Any]) -> bool:
    return not os.path.lexists(op["src"]) and bool(op.get("mark")) and _is(op["path"], op["mark"])


def _back_already(op: dict[str, Any], path: Path, log: Log) -> bool:
    """Whether an earlier try, which a crash cut off, had already moved this back."""
    if not _is_back(op):
        return False
    log(f"{show(path)} is back already")
    return True


def _count(path: Path) -> int:
    return sum(len(names) for _, _, names in os.walk(path)) if path.is_dir() else 1


def _bytes(path: Path) -> int:
    """How much is in it, to notice a copy that was cut off."""
    if path.is_symlink() or not path.is_dir():
        return os.lstat(path).st_size
    return sum(os.lstat(os.path.join(folder, name)).st_size for folder, _, names in os.walk(path) for name in names)


def _whole_of(path: Path) -> dict[str, int]:
    return {"count": _count(path), "bytes": _bytes(path)}


def _lacks(op: dict[str, Any], path: Path) -> str | None:
    """What is missing from a copy, compared with what was kept."""
    if op.get("count") and (now := _count(path)) < op["count"]:
        return f"{now} of its {op['count']} files"
    return "less in its files than before" if op.get("bytes") is not None and _bytes(path) < op["bytes"] else None


def _gone_already(op: dict[str, Any], path: Path, log: Log) -> bool:
    """For an Undo that takes something away: whether it is gone, so that the other steps can go on."""
    if os.path.lexists(path):
        return False
    if not op.get("undoing"):
        raise ActionError(f"{show(path)} is not there any more")
    log(f"{show(path)} is gone already")
    _sweep(op.get("made"))
    return True


def _drop(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path, ignore_errors=True)
    else:
        path.unlink(missing_ok=True)


def _same(op: dict[str, Any], path: Path) -> None:
    """Stop when something else is at this path than when the steps were shown, or than an earlier change left there."""
    if op.get("was") and not _is(path, op["was"]):
        raise ActionError(f"{show(path)} was replaced by something else since the steps were shown, so it was left alone")
    if op.get("shape") and _shape(path) != op["shape"]:
        raise ActionError(f"{show(path)} was changed since the steps were shown, so it was left alone. Look again")


def _still_there(entry: dict[str, Any] | None, plan: Plan) -> None:
    """Before an Undo changes anything: whether it is still the same Undo, and whether every copy it needs is there and complete."""
    if not entry or entry.get("undone") or not entry.get("undo") or plan.left and _print(entry["undo"]) != plan.left:
        raise ActionError("This was undone already, or its backup changed, since the steps were shown. Nothing was changed")
    taken = {op["path"] for op in plan.ops if op["op"] in ("stash", "stash_app", "stash_cli")}
    for op in plan.ops:
        if op["op"] in ("restore", "restore_app", "restore_cli") and not _is_back(op):
            if not os.path.lexists(op["src"]):
                raise ActionError(f"The backup of {show(op['path'])} is not there any more. Nothing was changed")
            if (op["path"] in taken or op["op"] != "restore") and _lacks(op, Path(op["src"])):
                raise ActionError(f"The backup of {show(op['path'])} is not complete any more" + (", so the one that is there now stays" if op["path"] in taken else "") + ". Nothing was changed")
        for row in op["files"] if op["op"] == "sync" else ():
            if "src" in row and not os.path.isfile(row["src"]):
                raise ActionError(f"The backup of {row['rel'] or show(op['path'])} is not there any more. Nothing was changed")


def sweep(activity: Activity) -> None:
    """After a crash: the half-made file or folder of the step it came in the middle of."""
    try:
        with only_one(wait=False):
            for folder in P.backups.glob("*T*-*") if P.backups.is_dir() else ():
                entry = activity.read(folder.name, ahead=True)
                ahead = (entry or {}).get("ahead")
                if entry and ahead and _cut_off(entry):
                    if ahead.get("away"):                        # a move to another disk: the original has a name of its own while that goes on
                        _finish_move(*map(Path, ahead["away"]))
                    for made in ahead.get("spares") or ():          # exactly the ones that step wrote down
                        if made.endswith(SPARE) and os.path.lexists(made) and inside(made, P.home):
                            _drop(Path(made))
    except (Busy, OSError):
        return


def _stash(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any] | None:
    path = Path(op["path"])
    if _gone_already(op, path, log):
        return None
    _same(op, path)
    if path.is_symlink():
        back = _ahead(op, {"op": "relink", "path": str(path), "target": os.readlink(path)})
        path.unlink()
        log(f"Removed the link {show(path)}")
        _sweep(op.get("made"))
        return back
    _check_removable(path)
    keep = private_dir(folder / "files") / f"{len(list((folder / 'files').iterdir()))}-{path.name}"
    back = _ahead(op, {"op": "restore", "path": str(path), "src": str(keep), "mark": _mark(path), **_whole_of(path)})
    _move_file(path, keep, op, back)
    log(f"Moved {show(path)} to {show(keep)}")
    _sweep(op.get("made"))
    return back


def _finish_move(source: Path, away: Path, target: Path) -> None:
    """After a crash in a move to another disk."""
    if not os.path.lexists(away):
        return
    if not os.path.lexists(target):
        if not os.path.lexists(source):
            os.rename(away, source)                              # it had not arrived yet
    elif _contents(away, True) == _contents(target, True):
        _drop(away)


def _move_file(source: Path, target: Path, op: dict[str, Any] | None = None, back: dict[str, Any] | None = None) -> None:
    """Completely or not at all. Only a move to another disk needs a copy, and there the original goes last. `back` is how it goes back, to write down where the original is in the meantime."""
    try:
        os.rename(source, target)
        return
    except OSError as error:
        if error.errno != errno.EXDEV:
            raise ActionError(f"{show(source)} could not be moved ({error.strerror}), so it was left as it is") from error
    away, tmp, before = spare(source), spare(target), _contents(source, True)
    note = lambda **more: _ahead(op, {**back, "spares": [str(tmp)], "away": [str(source), str(away), str(target)], **more}) if op and back else None  # noqa: E731
    note()
    try:
        shutil.copytree(source, tmp, symlinks=True) if source.is_dir() else shutil.copy2(source, tmp)
        os.rename(source, away)                              # from here on nothing new is written to it under its own name
        if _contents(away, True) != before or _contents(tmp, True) != before:
            os.rename(away, source)
            raise ActionError(f"{show(source)} was being changed while it was copied to the other disk, so it was left as it is. Try again")
        if back and back["op"] == "stash":
            note(was=_mark(tmp))
        os.rename(tmp, target)
    except (OSError, shutil.Error) as error:
        if not os.path.lexists(source) and os.path.lexists(away):
            os.rename(away, source)
        raise ActionError(f"{show(source)} could not be moved, so it was left as it is ({type(error).__name__})") from error
    finally:
        _drop(tmp)
    _drop(away)


def _restore(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any]:
    path = Path(op["path"])
    if _back_already(op, path, log):
        return {"op": "stash", "path": str(path), "was": _mark(path)}
    if os.path.lexists(path):
        raise ActionError(f"Something else is now at {show(path)}; move it first")
    path.parent.mkdir(parents=True, exist_ok=True)
    if not os.path.lexists(op["src"]):
        raise ActionError(f"The backup of {show(path)} is not there any more")
    _into(op, path)
    back = _ahead(op, {"op": "stash", "path": str(path), "was": _mark(op["src"])})
    _move_file(Path(op["src"]), path, op, back)
    log(f"Moved {show(path)} back")
    if lacks := _lacks(op, path):
        text = f"{show(path)} came back with {lacks}. The rest was no longer in the backup"
        log(text)
        op.get("notes", []).append(text)
    return {**back, "was": _mark(path)}


def _into(op: dict[str, Any], path: Path) -> None:
    """Stop when the folder something goes in leads somewhere else than when the steps were shown."""
    if op.get("into") and os.path.realpath(path.parent) != op["into"]:
        raise ActionError(f"{show(path.parent)} leads somewhere else now than when the steps were shown, so nothing was put there")


def _link(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any]:
    path = Path(op["path"])
    _into(op, path)
    if op["op"] == "relink" and path.is_symlink() and os.readlink(path) == op["target"]:
        log(f"The link {show(path)} is back already")
        return {"op": "unlink", "path": str(path), "target": op["target"]}
    if os.path.lexists(path):
        raise ActionError(f"Something is already at {show(path)}")
    back = _ahead(op, {"op": "unlink", "path": str(path), "target": op["target"], "made": _parents(path, make=False)})
    _parents(path)
    os.symlink(op["target"], path)
    log(f"Linked {show(path)}")
    return back


def _unlink(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any] | None:
    path = Path(op["path"])
    if op.get("undoing") and _gone_already(op, path, log):
        return None
    if not path.is_symlink() or os.readlink(path) != op["target"]:
        raise ActionError(f"{show(path)} has changed since, so it was left alone")
    back = _ahead(op, {"op": "relink", "path": str(path), "target": op["target"]})
    path.unlink()
    log(f"Removed the link {show(path)}")
    _sweep(op.get("made"))
    return back


def _copy(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any]:
    path = Path(op["path"])
    _into(op, path)
    if os.path.lexists(path):
        raise ActionError(f"Something is already at {show(path)}")
    tmp = spare(path)
    back = {"op": "stash", "path": str(path), "made": _parents(path, make=False)}
    _ahead(op, {**back, "spares": [str(tmp)], "yet": True})
    _parents(path)
    try:
        if os.path.isfile(op["src"]):
            shutil.copy2(op["src"], tmp)
        else:
            shutil.copytree(op["src"], tmp, symlinks=True, ignore=shutil.ignore_patterns(".git", ".DS_Store"))
        if op.get("holds") and _contents(tmp) != op["holds"]:
            raise ActionError(f"What should go to {show(path)} was changed since the steps were shown, so it was not used. Look again")
        _ahead(op, {**back, "spares": [str(tmp)], "was": _mark(tmp)})
        _into(op, path)
        os.rename(tmp, path)
    finally:
        _drop(tmp)
    log(f"Copied to {show(path)}")
    return {**back, "was": _mark(path)}


def _backup(op: dict[str, Any], folder: Path, log: Log) -> None:
    path = Path(op["path"])
    if path.is_dir():
        files = private_dir(folder / "files")
        shutil.copytree(path, files / f"{len(list(files.iterdir()))}-{path.name}", symlinks=True)
        log(f"Kept a copy of {show(path)}")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="surrogateescape")).hexdigest()


def _keep_config(file: Path, folder: Path) -> tuple[str | None, str | None]:
    """The file's text now, and where a private copy of it was kept."""
    text, keep = read_raw(file), None
    if text is not None:
        keep = private_dir(folder / "configs") / f"{len(list((folder / 'configs').iterdir()))}-{file.name}"
        with os.fdopen(os.open(keep, os.O_WRONLY | os.O_CREAT, 0o600), "wb") as handle:
            handle.write(text.encode("utf-8", errors="surrogateescape"))
    return text, str(keep) if keep else None


def _reverse_config(op: dict[str, Any], before: Any) -> dict[str, Any]:
    reverse = {k: op[k] for k in ("op", "file", "keys", "name")} | {"real": os.path.realpath(op["file"])}
    return {**reverse, "remove": True} if before is None else {**reverse, "value": before}


def _filled(value: Any) -> Any:
    try:
        return keys.fill(value)
    except keys.KeyMissing as error:
        raise ActionError(f"A key it needs is no longer in your {system.COMPUTER}’s {system.KEYSTORE}") from error


def _filled_file(text: str, name: str, new: dict[str, str] | None = None) -> str:
    try:
        filled = keys.fill_file(text, os.path.basename(name), new)
    except keys.KeyMissing as error:
        raise ActionError(f"A key it needs is no longer in your {system.COMPUTER}’s {system.KEYSTORE}") from error
    except keys.KeyUnfit as error:
        raise ActionError(f"{error}. Nothing was changed") from error
    fmt = {".toml": "toml", ".json": "json"}.get(os.path.splitext(name)[1])
    try:
        readable = fmt and bool(loads(keys.readable(text), fmt) or True)
    except ConfigError:
        return filled                                        # it had a mistake in it before
    try:
        readable and loads(filled, str(fmt))
    except ConfigError as error:
        raise ActionError(f"{name} could not be read any more with the key you typed in it, so nothing was changed") from error
    return filled


def _straight(root: Path, rel: str) -> None:
    """Stop when a folder on the way to a file is a link, which would lead out of the item, or a file."""
    for above in (root / rel).parents if rel else ():
        if above == root:
            return
        if above.is_symlink() or above.exists() and not above.is_dir():
            raise ActionError(f"{show(above)} is something else now than it was then. Move it away first")


def _place(root: Path, rel: str) -> Path:
    """Where a file of an item is. The item itself can be one file, and that can be a link to where the person keeps it."""
    return root / rel if rel else Path(os.path.realpath(root))


def _same_root(op: dict[str, Any], root: Path) -> None:
    """Nothing may be written through a link that was not there when the steps were shown, or to another folder in the same place."""
    if "real" in op and os.path.realpath(root) != op["real"]:
        raise ActionError(f"{show(root)} leads somewhere else now than when the steps were shown, so it was left alone")
    if "was" in op and (os.path.lexists(root) if op["was"] is None else root.is_dir() and not _is(root, op["was"])):
        raise ActionError(f"{show(root)} is something else now than when the steps were shown, so it was left alone")


def _sync(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any]:
    """Write some files of one item and take others away. The reverse is the same step with the earlier files."""
    root = Path(op["path"])
    if not inside(root, P.home) or inside(root, P.backups):
        raise ActionError(f"{show(root)} is not somewhere this panel writes")
    _same_root(op, root)
    if any(r["rel"] for r in op["files"]) and root.is_symlink():
        raise ActionError(f"{show(root)} is a link now, so nothing was written through it")
    for rel, sign in (op.get("after") or {}).items() if op.get("rolling") else ():          # nobody is asked here, so it only goes back when nobody touched it
        if _sign(_place(root, rel)) != sign:
            raise ActionError(f"{show(_place(root, rel))} was changed again right after it was written")
    for rel, sign in (op.get("signs") or {}).items():
        if _sign(_place(root, rel)) != sign:
            raise ActionError(f"{show(_place(root, rel))} was changed since the steps were shown, so nothing was done. Look again")
    data = {}
    for row in op["files"]:                         # all of them first, so a missing key or file stops this before anything changes
        if "link" not in row:
            raw = Path(row["src"]).read_bytes()
            if row.get("blob") and hashlib.sha256(raw).hexdigest() != row["blob"]:
                raise ActionError(f"The saved copy of {row['rel'] or show(root)} is damaged, so nothing was changed")
            data[row["rel"]] = _filled_file(raw.decode(), row["rel"] or root.name).encode() if row.get("fill") else raw
    place = lambda rel: _place(root, rel)  # noqa: E731
    for rel in [*(r["rel"] for r in op["files"]), *op["remove"]]:
        _straight(root, rel)
    keep, before, created, made, signs = None, [], [], [], {}
    for rel in [*(r["rel"] for r in op["files"]), *op["remove"]]:
        target = place(rel)
        signs[rel] = _sign(target)
        if target.is_symlink():
            before.append({"rel": rel, "link": os.readlink(target)})
        elif target.exists():
            keep = keep or private_dir(folder / "files") / f"{len(list((folder / 'files').iterdir()))}-{root.name}"
            kept = keep / rel if rel else keep
            kept.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target, kept)
            before.append({"rel": rel, "src": str(kept), "mode": target.stat().st_mode & 0o777, "blob": hashlib.sha256(kept.read_bytes()).hexdigest()})
        else:
            created.append(rel)
    done: list[str] = []
    back = lambda only=None: {"op": "sync", "path": str(root), "real": os.path.realpath(root), "files": [b for b in before if only is None or b["rel"] in only], "remove": [c for c in created if only is None or c in only], "made": sorted(set(made), key=len, reverse=True)}  # noqa: E731
    spares = {row["rel"]: spare(place(row["rel"])) for row in op["files"] if "link" not in row}
    _ahead(op, {**back(), "spares": [str(s) for s in spares.values()]})

    def still(rel: str) -> None:                             # copying the others took a moment, and an app or a person can have saved this one in the meantime
        if _sign(place(rel)) != signs[rel]:
            raise ActionError(f"{show(place(rel))} was changed just now, so it was left alone. Look again")
    try:
        for row in op["files"]:
            target = place(row["rel"])
            _straight(root, row["rel"])
            made += _parents(target)
            if "link" in row:
                still(row["rel"])
                target.unlink(missing_ok=True)
                done.append(row["rel"])
                os.symlink(row["link"], target)
                continue
            tmp = spares[row["rel"]]
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as handle:
                handle.write(data[row["rel"]])
            mode, now = int(row.get("mode") or 0o600), target.stat().st_mode & 0o777 if target.is_file() and not target.is_symlink() else 0o700
            os.chmod(tmp, mode & 0o700 if row.get("fill") else mode)          # with a key in it, it is only for this account
            still(row["rel"])
            os.replace(tmp, target)
            done.append(row["rel"])
        for rel in op["remove"]:
            target = place(rel)
            _straight(root, rel)
            still(rel)
            target.unlink(missing_ok=True)
            done.append(rel)
            while rel and (target := target.parent) != root and target.is_dir() and not any(target.iterdir()):
                target.rmdir()
    except (OSError, ActionError) as error:
        if done or made:                                     # only what was written already. The others are as somebody left them
            error.reverse = {**back(done), "after": {rel: _sign(place(rel)) for rel in done}}  # type: ignore[union-attr]
        for tmp in spares.values():
            _drop(tmp)
        raise
    _sweep(op.get("made"))
    log(f"Wrote {show(root)}" if op["files"] else f"Removed {show(root)}")
    return {**back(), "after": {rel: _sign(place(rel)) for rel in done}}


def _rest(path: str | Path, op: dict[str, Any]) -> str | None:
    """A fingerprint of a settings file apart from its servers and which plugins are on."""
    try:
        data = load(path)
    except ConfigError:
        return "unreadable"
    return _print({k: v for k, v in data.items() if k != op["key"] and k not in (op.get("keep") or ())} if isinstance(data, dict) else data) if os.path.exists(path) else None


def _servers_at(path: str | Path, key: str | None) -> dict[str, Any]:
    """The servers in a settings file right now."""
    try:
        data = load(path)
    except ConfigError:
        return {}
    return table(data.get(key)) if key and isinstance(data, dict) else {}


def _private(text: str, fmt: str | None = None) -> bool:
    """Whether there is a key in a settings file. In the entry of a server a short one counts as well."""
    found: keys.Found = {}
    keys.mask_text(text, found, settings=True)
    if found or not fmt:
        return bool(found)
    try:
        data = loads(text, fmt) if text.strip() else {}
    except ConfigError:
        return True
    tables = [t for name in ("mcpServers", "mcp_servers", "servers", "mcp") if isinstance(data, dict) for t in [data.get(name)] if isinstance(t, dict)]
    return any(isinstance(e, dict) and any(k in e for k in ("command", "url", "serverUrl", "httpUrl")) and has_private_values(canonical(e)) for t in tables for e in t.values())


def _settings(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any]:
    """Put a settings file back that holds servers too, in one go, so that no app ever sees it half done. Only the servers in `set` change; all others are taken as they are right now, and so are the lists in `keep`."""
    path, key = Path(op["path"]), op["key"]
    fmt = "toml" if path.suffix == ".toml" else "json"
    _same_root(op, path)
    if "rest" in op and _rest(path, op) != op["rest"]:
        raise ActionError(f"{show(path)} was changed since the steps were shown, so it was left alone. Look again")
    live, kept = _keep_config(path, folder)
    mode = os.stat(path).st_mode & 0o777 if live is not None else None
    then = None
    if op.get("src"):
        raw = Path(op["src"]).read_bytes()
        if hashlib.sha256(raw).hexdigest() != op["blob"]:
            raise ActionError(f"The saved copy of {show(path)} is damaged, so nothing was changed")
        then = raw.decode("utf-8", errors="surrogateescape")
        if "only" in op:                                    # the servers that are not ticked stay out, and nobody is asked for their keys
            now = _servers_at(path, key)
            saved = {"type": "settings", "name": path.name, "path": P.tilde(path), "files": [{"blob": op["blob"]}]}
            same = {name for name, entry in (points._servers_in(saved, then) if key and then.strip() else {}).items() if points.is_same(entry, now.get(name))}          # those stay the way they are written, with their comments
            then = points.trimmed(saved, {*same, *points.told_apart(saved, {name: op["set"][name] for name in op["only"]})})
        then = _filled_file(then, path.name) if op.get("fill") else then
    alone = op.get("unchanged") == _sha(live or "")          # for an Undo: nothing else touched it since
    lists = lambda text, name: (table((loads(text, fmt) if text and text.strip() else {}).get(name)) if name else {})  # noqa: E731
    servers = lambda text: lists(text, key)  # noqa: E731
    now = servers(live)
    for name, was in (op.get("seen") or {}).items():
        if _print(now.get(name)) != was:
            raise ActionError(f"“{name}” in {show(path)} was changed since the steps were shown, so nothing was done. Look again")
    if alone and then is None and live is not None:         # it was not there before
        back = {"op": "settings", "path": str(path), "real": os.path.realpath(path), "key": key, "keep": op.get("keep") or [], "src": kept, "blob": _sha(live), "mode": mode, "set": {}, "unchanged": _sha("")}
        _ahead(op, back)
        os.unlink(os.path.realpath(path))
        _sweep(op.get("made"))
        log(f"Removed {show(path)}, which was not there before")
        return back
    if alone:
        new, want = then, servers(then)
    else:
        new, want = live if then is None else then, dict(now)
        for name, value in op["set"].items():
            if value is None:
                want.pop(name, None)
            else:
                want[name] = _filled(value) if op.get("fill") else value
        have = servers(new)
        for name in dict.fromkeys([*have, *want]):
            if name not in want:
                new = edited(new or "", fmt, [key], name, remove=True)
            elif have.get(name) != want[name]:
                new = edited(new or "", fmt, [key], name, want[name])
        for own in (op.get("keep") or ()) if live is not None else ():          # each plugin has a tick of its own
            was, stays = lists(new, own), lists(live, own)
            for name in dict.fromkeys([*was, *stays]):
                if was.get(name) != stays.get(name):
                    new = edited(new or "", fmt, [own], name, stays.get(name), remove=name not in stays)
        for own in (op.get("keep") or ()) if live is None else ():          # with no entry a plugin is the way it is now
            for name in op.get("without") or ():
                if name in lists(new, own):
                    new = edited(new or "", fmt, [own], name, remove=True)
        if servers(new) != want:
            raise ConfigError("this file is laid out in a way that can't be put together safely; change it by hand")
    made, tmp = _parents(path) if live is None else [], spare(os.path.realpath(path))
    back = {"op": "settings", "path": str(path), "real": os.path.realpath(path), "key": key, "keep": op.get("keep") or [], "src": kept, "blob": _sha(live) if live is not None else None, "mode": mode, "unchanged": _sha(new or ""), "made": made,
            "set": {name: now.get(name) for name in {*now, *want} if now.get(name) != want.get(name)}}
    _ahead(op, {**back, "spares": [str(tmp)]})
    then_mode = op.get("mode")
    if not alone and _private(new or "", fmt):              # with a key in it, it is only for this account
        then_mode = (then_mode or mode or 0o600) & 0o700
    write_atomic(path, new or "", expected=live, mode=then_mode, tmp=tmp)
    log(f"Put {show(path)} back")
    return back


def _stash_app(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any] | None:
    path = Path(op["path"])
    if _gone_already(op, path, log):
        return None
    if not macapps.movable(path):
        raise ActionError(f"{show(path)} is not somewhere this panel removes things from")
    _same(op, path)
    if op.get("app") and macapps.running(op["app"]):
        raise ActionError(f"{path.stem} is open now. Quit it and try again")
    if op.get("of") and any(os.path.lexists(place) for place in (op["of"], *op.get("also", ()))):
        raise ActionError(f"{Path(op['of']).stem} is still installed, so its data stays")
    keep = private_dir(folder / "files") / f"{len(list((folder / 'files').iterdir()))}-{path.name}"
    back = _ahead(op, {"op": "restore_app", "path": str(path), "src": str(keep), "mark": _mark(path), "app": op.get("app"), **_whole_of(path)})
    _move(path, keep)
    if system.LINUX:
        macapps.forget_scan()
    log(f"Moved {show(path)} to {show(keep)}")
    return back


def _stash_cli(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any] | None:
    """A command or a tool's program folder. A plain rename, so it happens completely or not at all."""
    path = Path(op["path"])
    if _gone_already(op, path, log):
        return None
    if not clitools.movable(path):
        raise ActionError(f"{show(path)} is not somewhere this panel removes things from")
    _same(op, path)
    if path.is_symlink():
        return _stash(op, folder, log)
    keep = private_dir(folder / "files") / f"{len(list((folder / 'files').iterdir()))}-{path.name}"
    back = _ahead(op, {"op": "restore_cli", "path": str(path), "src": str(keep), "mark": _mark(path), **_whole_of(path)})
    os.rename(path, keep)
    log(f"Moved {show(path)} to {show(keep)}")
    return back


def _restore_cli(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any]:
    path = Path(op["path"])
    if _back_already(op, path, log):
        return {"op": "stash_cli", "path": str(path), "was": _mark(path)}
    if os.path.lexists(path):
        raise ActionError(f"Something else is now at {show(path)}; move it first")
    _into(op, path)
    path.parent.mkdir(parents=True, exist_ok=True)
    back = _ahead(op, {"op": "stash_cli", "path": str(path), "was": _mark(op["src"])})
    os.rename(op["src"], path)
    log(f"Moved {show(path)} back")
    return {**back, "was": _mark(path)}


def _restore_app(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any]:
    path = Path(op["path"])
    if _back_already(op, path, log):
        return {"op": "stash_app", "path": str(path), "was": _mark(path)}
    if os.path.lexists(path):
        raise ActionError(f"Something else is now at {show(path)}; move it first")
    if not macapps.movable(path, Path(op["src"])):
        raise ActionError(f"{show(path)} is not somewhere this panel puts apps")
    _into(op, path)
    path.parent.mkdir(parents=True, exist_ok=True)
    back = _ahead(op, {"op": "stash_app", "path": str(path), "app": op.get("app"), "was": _mark(op["src"])})
    _move(Path(op["src"]), path)
    log(f"Moved {show(path)} back")
    return {**back, "was": _mark(path)}


def _move(source: Path, target: Path) -> None:
    """Only a plain rename: it either happens completely or not at all."""
    try:
        os.rename(source, target)
    except PermissionError as error:
        if system.LINUX:
            raise ActionError(f"Ubuntu did not allow it for {source.name}, because it belongs to another account") from error
        raise ActionError(f"macOS did not allow it for {source.name}. Open System Settings, Privacy & Security, App Management, switch on Mac Control Panel, and try again") from error
    except OSError as error:
        raise ActionError(f"{source.name} could not be moved ({error.strerror})") from error


def _schedule(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any]:
    now = checkup.plist().read_bytes() if checkup.plist().exists() else None
    _ahead(op, {"op": "schedule", "job": now.decode() if now else None})
    before = checkup.install(op["job"].encode() if op["job"] else None)
    log("The weekly check-up is on" if op["job"] else "The weekly check-up is off")
    if op["job"]:
        checkup.may_notify()
    return {"op": "schedule", "job": before.decode() if before else None}


def _save_point(op: dict[str, Any], folder: Path, log: Log) -> None:
    try:
        point = points.save(op["store"], op["name"], log)
    except points.PointError as error:
        raise ActionError(f"The restore point could not be saved, so nothing was changed: {error}") from error
    log(f"Saved the restore point “{op['name']}”")
    if point["missed"]:
        log(f"Not in the restore point: {', '.join(point['missed'][:20])}")
    if text := points.gaps(point):
        if op.get("strict"):                                # going on would leave nothing to go back to
            raise ActionError(f"Nothing was changed, because {text}. Unlock it and try again" + (", or update them one at a time" if "updating" in op["name"] else ""))
        log(text[0].upper() + text[1:])
        op.get("notes", []).append(text)


def _keep_keys(op: dict[str, Any], folder: Path, log: Log) -> None:
    here = {key_id: keys.KEYS.get(key_id) for key_id in op["keys"]}
    if any(now is not None and now != op["keys"][key_id] for key_id, now in here.items()):          # all of them first, before one is kept
        raise ActionError(f"Your {system.COMPUTER} has the key itself by now, and it is not what you typed, so nothing was changed. Look at the restore point again")
    kept: list[str] = []
    for key_id, value in op["keys"].items():
        if here[key_id] is None:
            if keys.KEYS.put(value, key_id, new=True) != key_id:
                left = [*(k for k in kept if not keys.KEYS.gone(k)), *({key_id} & keys.KEYS.unsure)]          # only those that were put in just now. The one that was refused can be somebody's own
                raise ActionError(f"Your {system.COMPUTER}’s {system.KEYSTORE} did not take the key. Unlock it and try again"
                                  + (f". What you typed for {len(left)} of them can still be in there, because it did not say that it was taken out again" if left else ""))
            if key_id in keys.KEYS.fresh:                # a store that was locked a moment ago can turn out to have it
                kept.append(key_id)
    keys.was_typed(kept)
    log(f"Kept what you typed in your {system.COMPUTER}’s {system.KEYSTORE}")


def _clear(op: dict[str, Any], folder: Path, log: Log) -> None:
    if op.get("was") and not _is(op["path"], op["was"]):
        raise ActionError(f"{show(op['path'])} is another folder now than when the steps were shown, so it was left alone")
    diskspace.clear(op["path"], bool(op.get("whole")), op.get("busy"), op["store"].active if op.get("store") else None)
    log(f"Cleared {show(op['path'])}")


def _leftovers(op: dict[str, Any], folder: Path, log: Log) -> None:
    (diskspace.remove_images if op["op"] == "remove_images" else diskspace.remove_simulators)(op["ids"], log)


def _drop_kept(op: dict[str, Any], folder: Path, log: Log) -> None:
    for entry_id in op["ids"]:
        op["activity"].forget(entry_id)
    log(f"Deleted the undo copies of {len(op['ids'])} changes")


def _check(op: dict[str, Any], folder: Path, log: Log) -> None:
    wrong = safe_updates.check(op, lambda command: _run(command, folder, log), log)
    if wrong:
        raise ActionError("; ".join(wrong))


def _self_update(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any]:
    try:
        before = selfupdate.install(op["version"], op["sha"], log) if op["op"] == "self_update" else selfupdate.go_back(op["version"], log)
    except selfupdate.UpdateError as error:
        raise ActionError({"gh": "GitHub’s own tool is not here any more", "sign-in": "GitHub wants you to sign in again", "access": "GitHub did not give access to the project",
                           "offline": "GitHub could not be reached. Check your internet connection and try again"}.get(str(error), str(error))) from error
    return {"op": "self_back", "version": before}


def _of_project(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any] | None:
    care, project, kind = op["care"], op["project"], op["op"]
    if op.get("commit") and not (kind == "project_out" and op.get("kept")) and (care.data["kept"].get(project) or {}).get("commit") != op["commit"]:
        raise ActionError("That update is not there any more, or a newer one took its place, so nothing was changed")
    try:
        if kind == "project_update":
            kept = project_update.update(care, op, log)
            count = len(kept["moved"])
            op["told"] |= {"good": kept["proof"] == "passed", "text": f"{count} package{'s' if count != 1 else ''} updated on the copy. " + " ".join((f"{s['where']}: " if len(kept["said"]) > 1 else "") + s["said"] + "." for s in kept["said"])
                           + "".join(f" {x['where']} was left out: {x['said']}." for x in kept["left"]) + (f" Big steps, so try the project after you put it in: {join(big[:6])}{' and others' if len(big) > 6 else ''}." if (big := project_update.big_steps(kept)) else "") + " Your project has not changed yet: put the update in when you want it."}
            return {"op": "project_unkeep", "project": project, "path": kept["path"], "commit": kept["commit"]}
        if kind == "project_use":
            kept = care.data["kept"].get(project) or {}
            back = _ahead(op, {"op": "project_out", "project": project, "path": kept.get("path"), "commit": kept.get("commit"), "kept": kept})
            project_update.use(care, project, log)
            care.check_one(project)
            op["told"] |= {"good": True, "text": "The update is in your project. Nothing went to GitHub."}
            return back
        if kind == "project_out":
            project_update.take_out(care, project, log, op.get("kept"))
            care.check_one(project)
        elif kind in ("project_drop", "project_unkeep"):
            if kind == "project_drop" and (now := care.data["kept"].get(project)):
                _ahead(op, {"op": "project_back", "project": project, "path": now["path"], "kept": dict(now)})
            kept = project_update.throw_away(care, project, log)
            return {"op": "project_back", "project": project, "path": kept["path"], "kept": kept} if kind == "project_drop" else None
        else:
            project_update.bring_back(care, project, op["kept"], log)
    except project_update.UpdateFailed as error:
        if "told" in op:
            op["told"] |= {"good": False, "text": f"{error}."}
        raise ActionError(str(error)) from error
    return None


def _unchanged(op: dict[str, Any], now: Any) -> None:
    """Stop when an entry is not the one that was there when the steps were shown. `now` is None when it is not there."""
    if op.get("leads") and os.path.realpath(op["file"]) != op["leads"]:
        raise ActionError(f"{show(op['file'])} leads to another file now than when the steps were shown, so it was left alone")
    if "seen" in op and _print(now) != op["seen"]:
        raise ActionError(f"“{op['name']}” in {show(op['file'])} was changed since the steps were shown, so it was left alone. Look again")


def _config(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any] | None:
    op = {**op, "value": _filled(op["value"])} if op.get("fill") else op
    file = Path(op["file"])
    fmt = "toml" if file.suffix == ".toml" else "json"
    text, kept = _keep_config(file, folder)
    data = loads(text, fmt) if text and text.strip() else {}
    before = get_entry(data, op["keys"], op["name"])
    _unchanged(op, before)
    if "within" in op and _print(get_entry(data, op["keys"][:-1], op["keys"][-1])) != op["within"]:
        raise ActionError(f"“{op['keys'][-1]}” in {show(file)} was changed since the steps were shown, so it was left alone. Look again")
    if op.get("remove") and before is None:
        if op.get("calm"):
            _sweep(op.get("made") if text is None else None)
            return None
        raise ActionError(f"“{op['name']}” is no longer in {show(file)}")
    if op.get("created") and text is not None and _sha(text) == op["unchanged"]:
        back = _ahead(op, {**_reverse_config(op, before), "left": None})
        os.unlink(os.path.realpath(file))          # the panel made this file and nothing was added since. When a link leads to it, the link was there before
        _sweep(op.get("made"))
        log(f"Removed {show(file)}, which was made for this")
        return back
    original = read_raw(op["original"]) if op.get("original") else None
    if original is not None and text is not None and not op.get("whole"):          # saved by a version that wrote no checksum down: it is whole when putting only this entry back gives the same
        try:
            only = edited(text, fmt, op["keys"], op["name"], op.get("value"), remove=bool(op.get("remove")))
            op = {**op, "whole": _sha(original) if loads(only, fmt) == loads(original, fmt) else "unknown"}
        except ConfigError:
            op = {**op, "whole": "unknown"}
    if original is not None and op.get("whole") and _sha(original) != op["whole"]:
        log(f"The saved copy of {show(file)} is damaged, so only “{op['name']}” is put back")
        original = None
    if op.get("undoing") and text is not None and text == original:
        log(f"{show(file)} is back already")
        return None
    if original is not None and text is not None and _sha(text) == op["unchanged"]:
        new = original                    # nothing else touched the file since, so put it back exactly as it was
    else:
        new = edited(text or "", fmt, op["keys"], op["name"], op.get("value"), remove=bool(op.get("remove")))
    made, tmp = _parents(file) if text is None else [], spare(os.path.realpath(file))
    within = {"within": _print(get_entry(loads(new, fmt), op["keys"][:-1], op["keys"][-1]))} if "within" in op else {}
    back = {**_reverse_config(op, before), **within, "left": None if op.get("remove") else _print(op["value"]), "original": kept, "unchanged": _sha(new), **({"whole": _sha(text)} if text is not None else {}), **({"created": True, "made": made} if text is None else {})}
    _ahead(op, {**back, "spares": [str(tmp)]})
    mode = os.stat(file).st_mode & 0o777 if text is not None else None
    if op.get("undoing") and op.get("mode") is not None and mode == op["mode"] & 0o700 and (new == original or not _private(new, fmt)):          # another key can have come into it since
        mode, back["close"] = op["mode"], True               # and when this is undone in turn, its key comes back
    elif mode is not None and mode & 0o077 and (op.get("close") or not op.get("undoing")) and not op.get("remove") and isinstance(op.get("value"), dict) and has_private_values(canonical(op["value"])):
        back["mode"], mode = mode, mode & 0o700              # there is a key in it from now on
        _ahead(op, {**back, "spares": [str(tmp)]})
        log(f"Only your account can read {show(file)} from now on, because there is a key in it")
    write_atomic(file, new, expected=text, mode=mode, tmp=tmp)
    log(f"{'Took' if op.get('remove') else 'Wrote'} “{op['name']}” {'out of' if op.get('remove') else 'to'} {show(file)}")
    return back


def _claude_mcp(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any] | None:
    """User and per-project servers in ~/.claude.json, changed by Claude Code itself."""
    op = {**op, "value": _filled(op["value"])} if op.get("fill") else op
    file = Path(op["file"])
    _keep_config(file, folder)
    before = get_entry(load(file), op["keys"], op["name"])
    local = op["keys"][0] == "projects"
    cwd = op["keys"][1] if local else str(P.home)
    scope = "local" if local else "user"
    _unchanged(op, before)
    if op.get("remove") and before is None:
        if op.get("calm"):
            return None
        raise ActionError(f"“{op['name']}” is no longer in {show(file)}")
    claude = which("claude")
    if not claude or not os.path.isdir(cwd):
        return _config({**op, "op": "config"}, folder, log)
    _ahead(op, _reverse_config(op, before))
    if before is not None:
        _claude([claude, "mcp", "remove", "-s", scope, "--", op["name"]], cwd, None)
    if not op.get("remove"):
        try:
            _claude([claude, "mcp", "add-json", "-s", scope, "--", op["name"], "-"], cwd, json.dumps(op["value"]))
        except ActionError:
            if before is not None:
                _claude([claude, "mcp", "add-json", "-s", scope, "--", op["name"], "-"], cwd, json.dumps(before))
            raise
    after = get_entry(load(file), op["keys"], op["name"])
    if (after is None) != bool(op.get("remove")):
        raise ActionError("Claude Code did not make the change")
    log(f"Claude Code {'removed' if op.get('remove') else 'saved'} “{op['name']}”")
    return {**_reverse_config(op, before), "left": _print(after)}


def _claude(argv: list[str], cwd: str, stdin: str | None) -> None:
    try:
        done = subprocess.run(argv, cwd=cwd, input=stdin or "", capture_output=True, text=True, timeout=60, env=_clean_env(), start_new_session=True)
    except subprocess.TimeoutExpired as error:
        raise ActionError("Claude Code did not answer within a minute") from error
    if done.returncode and "inside a Claude Code session" in done.stderr + done.stdout:
        raise ActionError(f"Claude Code only accepts this when a person runs it. Quit the panel, open it yourself from {'its icon' if system.LINUX else 'Applications'} (not from a Claude session), and try again")
    if done.returncode:
        raise ActionError("Claude Code said: " + VAULT.scrub((done.stderr or done.stdout).strip())[-300:])


def _clean_env() -> dict[str, str]:
    """Drop editor and npm leftovers that change how tools behave. Claude Code's own markers stay: it uses them to tell an agent from a person."""
    return {k: v for k, v in scan_tools.env().items() if not k.startswith(("ELECTRON", "VSCODE", "npm_"))}


def _run(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any] | None:
    argv = list(op["argv"])
    program = which(argv[0])
    if not program:
        raise ActionError(f"{argv[0]} is not on this {system.COMPUTER}")
    if op.get("app") and macapps.running(op["app"]):
        raise ActionError(f"{op['app']['name']} is open now. Quit it and try again")
    if awake := next((p for p in op.get("idle") or () if (macapps.running(p) if p["kind"] == "macapp" else updates.running(p))), None):
        raise ActionError(f"{awake.get('title') or awake['name']} is running now, or the panel can’t tell whether it is, so it was left alone. Quit it and try again")
    if op.get("newest"):                                    # these always install the newest version, so that has to be the one that was shown
        manager, name, shown = op["newest"]
        try:
            latest = updates.latest_version(manager, name)
        except Exception as error:  # noqa: BLE001 - without an answer nobody knows what would be installed
            raise ActionError(f"The newest version of {name} could not be looked up ({type(error).__name__}), so it was left alone") from error
        if latest != shown:
            raise ActionError(f"{name} {latest} came out since the steps were shown, which had {shown}. Check for updates and look again")
    if op.get("still") and (reason := op["still"]()):
        if op.get("bag") is not None and op.get("for"):
            op["bag"].setdefault("refused", set()).update(op["for"])          # so nothing of it may be put back either
        raise ActionError(f"{reason}, so nothing was done. Check for updates and look again")
    if op.get("here") and (here := op["here"]()) is not False:          # another panel or a Terminal was first, and an Undo must not take that away
        if here is None:
            raise ActionError("It could not be looked up whether it is here already, so nothing was installed. Try again in a moment")
        log("It is here already, so nothing was installed")
        return None
    if op.get("busy") and diskspace.in_use(op["busy"]):
        raise ActionError("Something started using it since the steps were shown, so it was left alone")
    for place, mark in zip(op.get("clears") or (), op.get("marks") or ()):
        if not diskspace.may_clear(place) or not _is(place, mark):
            raise ActionError(f"{show(place)} is another folder now than when the steps were shown, so it was left alone")
    if word := next((w for p in op.get("clears") or () if (w := diskspace.holds_protected(Path(p)))), None):
        raise ActionError(f"It holds parts of {word} now, so it was left alone")
    log("$ " + " ".join(op.get("shown") or argv))
    # No terminal and no input, so a command that wants a password fails instead of waiting for one nobody can see.
    process = subprocess.Popen([program, *argv[1:]], cwd=op.get("cwd") or str(P.home), env=_clean_env(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, errors="replace", start_new_session=True)
    timer = threading.Timer(1800, lambda: os.killpg(process.pid, signal.SIGTERM))
    timer.start()
    needs_password = busy = False
    try:
        assert process.stdout
        for line in process.stdout:
            line = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", line).rstrip()
            needs_password |= "sudo:" in line and ("password" in line or "terminal" in line)
            busy |= "Could not get lock" in line or "has install-snap" in line or "has refresh-snap" in line
            if line and not re.fullmatch(r"\(Reading database \.\.\.( \d+%)?", line):          # apt counts up, one line for every step
                log(line[:2000])
        code = process.wait()
    finally:
        timer.cancel()
        if process.stdout:
            process.stdout.close()
    if system.LINUX:
        macapps.forget_scan()
    if code:
        if argv[0] == "pkexec" and code in (126, 127):
            raise ActionError("Ubuntu did not get your password, so this was not done" if code == 126 else "Ubuntu did not ask for your password. Open the panel from its icon on the desktop and try again")
        if busy:
            raise ActionError("Ubuntu is installing something else right now. Wait a few minutes and try again")
        if needs_password:
            raise ActionError(f"This needs your {system.COMPUTER} password. Run it yourself in Terminal: " + " ".join(op.get("shown") or argv))
        raise ActionError(f"{os.path.basename(argv[1] if argv[0] == 'pkexec' else argv[0])} reported a problem (code {code})")
    if (there := op.get("there") or op.get("here")) and not there():
        text = f"{os.path.basename(argv[0])} said it was done, but the result can’t be found, so look for yourself"
        log(text)
        op.get("notes", []).append(text)
        if op.get("here"):                                   # an Undo would take away what somebody installs later
            return None
    return {"op": "run", "argv": op["undo"], "cwd": op.get("cwd")} if op.get("undo") else None


def _apt(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any] | None:
    """apt is asked again right before it runs, because the answer can have changed since the steps were shown."""
    look = macapps.simulate(op["check"])
    if look["error"]:
        raise ActionError(f"apt can’t do this now: {look['error']}")
    extra = sorted(set(look["remove"]) - set(op["allow"]))
    if extra:
        raise ActionError(f"It would now also remove {join(extra[:6])}, so nothing was done")
    if "along" in op and (more := sorted({*look["add"], *look["newer"]} - set(op["along"]) - set(op.get("versions") or op["check"][1:]))):
        raise ActionError(f"It would now also change {join(more[:6])}, so nothing was done. Look again")
    if "versions" in op and (other := next((n for n, v in op["versions"].items() if look["newer"].get(n) != v), None)):
        raise ActionError(f"There is another version of {other} by now than the one that was shown, so nothing was done. Look again")
    chosen = op["check"][1:]
    if op["check"][0] == "install" and "--only-upgrade" not in chosen and not set(chosen) & {*look["add"], *look["newer"]}:
        log("It is here already, so nothing was installed")
        return None
    _run({**op, "undo": None}, folder, log)
    return op.get("undo") if op["check"][0] == "remove" or set(chosen) <= set(look["add"]) else None          # an older one was here before, so an Undo must not take it away


def _keep_npm(op: dict[str, Any], folder: Path, log: Log) -> None:
    now = scan_tools.npm_version()
    if now and not updates.newer(op["version"], now):
        return
    log(f"The update put npm back to {now}. Installing npm {op['version']} again" if now else f"npm does not start any more. Installing npm {op['version']} again")
    _run(op, folder, log)
    now = scan_tools.npm_version()
    if now != op["version"]:
        raise ActionError(f"npm is at {now}, not {op['version']}" if now else "npm does not start")
    log(f"npm is at {now} again")


def _origin(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any]:
    file = P.state / "origins.json"
    private_dir(P.state)
    text, name = read_raw(file), P.tilde(op["path"])
    before = get_entry(loads(text, "json"), [], name) if text and text.strip() else None
    back = _ahead(op, {"op": "origin", "path": op["path"], "record": before} if before else {"op": "forget", "path": op["path"]})
    write_atomic(file, edited(text or "", "json", [], name, op["record"]), expected=text)
    return back


def _mode(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any]:
    """Through an open file that is not a link, so that it is certain which one gets the permissions. An Undo never opens up a file that was changed or replaced since."""
    path = Path(op["path"])
    try:
        handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise ActionError(f"{show(path)} is not a file the panel can change ({error.strerror})") from error
    try:
        info = os.fstat(handle)
        before = info.st_mode & 0o777
        if op.get("was") and [info.st_ino, info.st_size, info.st_mtime_ns] != op["was"][1:4] or op.get("now") is not None and before != op["now"]:
            raise ActionError(f"{show(path)} is another file now, or was changed since, so its permissions were left alone")
        back = _ahead(op, {"op": "mode", "path": op["path"], "mode": before, "was": _mark(path), "now": op["mode"]})
        os.fchmod(handle, op["mode"])
    finally:
        os.close(handle)
    log(f"Changed who can read {show(path)}")
    return back


_SWITCHED_IN = {"~/.claude/settings.json": "claude-code", "~/.codex/config.toml": "codex"}          # the settings file that says which plugins of an app are on


def _kept_text(row: dict[str, Any]) -> str | None:
    """What an Undo would put back in a settings file."""
    try:
        return Path(row["src"]).read_text(encoding="utf-8", errors="replace")
    except (KeyError, TypeError, OSError):
        return None


def _origins() -> dict[str, Any]:
    """Where the skills came from that the panel put here."""
    try:
        return table(load(P.state / "origins.json"))
    except ConfigError:
        return {}


def _forget(op: dict[str, Any], folder: Path, log: Log) -> dict[str, Any] | None:
    file = P.state / "origins.json"
    text, name = read_raw(file), P.tilde(op["path"])
    before = loads(text, "json").get(name) if text and text.strip() else None
    if before is None:
        return None
    back = _ahead(op, {"op": "origin", "path": op["path"], "record": before})
    write_atomic(file, edited(text or "", "json", [], name, remove=True), expected=text)
    return back


OPS: dict[str, Callable[[dict[str, Any], Path, Log], dict[str, Any] | None]] = {
    "stash": _stash, "restore": _restore, "link": _link, "unlink": _unlink, "relink": _link, "copy": _copy, "backup": _backup, "config": _config,
    "claude_mcp": _claude_mcp, "run": _run, "apt": _apt, "keep_npm": _keep_npm, "origin": _origin, "forget": _forget, "mode": _mode, "sync": _sync, "settings": _settings, "save_point": _save_point, "keep_keys": _keep_keys, "schedule": _schedule, "stash_app": _stash_app, "restore_app": _restore_app, "stash_cli": _stash_cli, "restore_cli": _restore_cli,
    "self_update": _self_update, "self_back": _self_update, "check": _check, "clear": _clear, "drop_kept": _drop_kept, "remove_images": _leftovers, "remove_simulators": _leftovers, **{f"project_{k}": _of_project for k in ("update", "use", "out", "drop", "unkeep", "back")}, "nothing": lambda op, folder, log: None,
}
