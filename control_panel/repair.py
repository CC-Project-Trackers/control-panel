"""Fix it for me: find out why something is broken, say it in plain words, and offer repairs that go through a normal plan."""

from __future__ import annotations

from difflib import SequenceMatcher
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any, Callable

from . import guard, points, scan_ai, scan_tools, system, updates
from .apps import BY_ID, canonical, which
from .configio import ConfigError, loads, read_raw
from .paths import P, inside
from .redact import VAULT
from .safety import on_this_computer, package

if TYPE_CHECKING:
    from .actions import Plan, Planner

# What brings a command that servers often need: (installer, package).
BRINGS = {"node": ("brew", "node"), "npm": ("brew", "node"), "npx": ("brew", "node"), "uv": ("brew", "uv"), "uvx": ("brew", "uv"), "bun": ("brew", "bun"), "bunx": ("brew", "bun"),
          "deno": ("brew", "deno"), "pnpm": ("npm", "pnpm"), "pipx": ("brew", "pipx"), "go": ("brew", "go"), "cargo": ("brew", "rust"), "python3": ("brew", "python"), "git": ("brew", "git")}
if system.LINUX:
    BRINGS = {"node": ("apt", "nodejs"), "npm": ("apt", "npm"), "npx": ("apt", "npm"), "uv": ("pipx", "uv"), "uvx": ("pipx", "uv"), "pnpm": ("npm", "pnpm"), "pipx": ("apt", "pipx"), "go": ("apt", "golang-go"),
              "cargo": ("apt", "cargo"), "git": ("apt", "git"), "deno": ("snap", "deno")}
KEY_NAME = re.compile(r"\b([A-Z][A-Z0-9]*_[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PAT|PASSWORD)|(?:API|ACCESS|AUTH)_?(?:KEY|TOKEN))\b")
SCRIPT = re.compile(r"\.(?:m?js|cjs|ts|py|sh|rb)$")


class Fix:
    def __init__(self, fix_id: str, label: str, about: str, make: Callable[["Plan", str | None], None], *, ask: dict[str, Any] | None = None) -> None:
        self.id, self.label, self.about, self.make, self.ask = fix_id, label, about, make, ask


def look(planner: "Planner", request: dict[str, Any]) -> dict[str, Any]:
    """What is wrong, and what can be done. Tests a server when that has not been done yet."""
    why, fixes, _ = _find(planner, request)
    return VAULT.scrub_data({"why": why, "fixes": [{"id": f.id, "label": f.label, "about": f.about, "ask": f.ask} for f in fixes]})


def plan(planner: "Planner", request: dict[str, Any]) -> "Plan":
    from .actions import ActionError, Plan
    _, fixes, p = _find(planner, request, again=False)
    fix = next((f for f in fixes if f.id == request.get("fix")), None)
    if not fix:
        raise ActionError("That repair no longer fits. Close this and press Fix it again")
    made = Plan(f"Fix {p['name']}")
    fix.make(made, str(request.get("value") or "").strip() or None)
    if made.undo == "full" and any(op["op"] == "run" and not op.get("undo") for op in made.ops):
        made.undo = "none"
    if p.get("kind") == "mcp" and fix.id != "remove":
        if fix.id == "file":                                 # nothing proves that it is the same one, and it would get this server's keys
            made.warn(f"The file has the same name and is in a folder with the same name, but the panel can’t tell for certain that it is the same one. Look at it first. {p['name']} is not started after this: press Test when you are sure.")
        elif p.get("project"):                               # each start or call of those is asked for by itself, with what will run in view
            made.warn(f"{p['name']} belongs to a project, so it is not tested after this. Press Test on it when you want to see whether it works.")
        else:
            made.retest = (p["id"], partial(planner.test, asked=True))
            made.steps.append("Test it again")
    if p.get("project"):
        made.projects.add(p["project"])
    if p.get("apps") and fix.id != "remove":
        planner._restart_note(made, [p])
    return made


def _find(planner: "Planner", request: dict[str, Any], *, again: bool = True) -> tuple[str, list[Fix], dict[str, Any]]:
    from .actions import ActionError
    if request.get("file"):
        return _settings(planner, str(request["file"]))
    p = planner._placements([request.get("id")])[0]
    if p["kind"] == "mcp":
        why, fixes = _server(planner, p, again)
    elif p.get("manager"):
        why, fixes = _tool(planner, p)
    elif p["status"] == "broken":
        why, fixes = _link(planner, p)
    else:
        raise ActionError(f"Nothing seems to be wrong with {p['name']}")
    if p["lock"]:
        return f"{why} The panel can’t change it here. {p['lock']}.".replace("..", "."), [f for f in fixes if f.id.startswith("install")], p
    if p.get("bundle"):
        return f"{why} It came with {p['bundle']['name']}, so update or reinstall that.", [f for f in fixes if f.id.startswith("install")], p
    return why, fixes, p


# ------------------------------------------------------------------ servers
def _server(planner: "Planner", p: dict[str, Any], again: bool) -> tuple[str, list[Fix]]:
    from .actions import show
    entry = planner.server_entry(p)
    server, fixes = canonical(entry), []
    place, name, folder = show(p["path"]), p["name"], p["project"] or str(P.home)
    command, args = str(server["command"] or ""), server["args"]
    base = os.path.basename(command)

    def change(step: str, new: dict[str, Any]) -> Callable[["Plan", str | None], None]:
        return lambda made, value: made.add(step, planner._mcp_op(p["path"], p["keys"], name, new))
    remove = Fix("remove", "Take it out", f"Removes {name} from {place}. You can undo this.", lambda made, value: made.absorb(planner.remove({"ids": [p["id"]]})))

    if command and not command.startswith("./") and "$" not in command and not which(command):
        why = f"{place} says to start it with “{command}”, but that is not on this {system.COMPUTER}."
        found = which(base) if command != base else None
        if found:
            fixes.append(Fix("moved", f"Use the {base} that is here", f"It is now in {show(os.path.dirname(found))}. Changes one word in {place}.", change(f"Start it with {show(found)} in {place}", _swap(entry, command, found))))
        elif base == "python" and which("python3"):
            fixes.append(Fix("moved", "Use python3", f"This {system.COMPUTER} has Python under that name.", change(f"Start it with python3 in {place}", _swap(entry, command, "python3"))))
        if not found and (bring := BRINGS.get(base)):
            fixes.append(_install(planner, base, *bring))
        return why, [*_from_point(planner, p), *fixes, remove]

    for word in args:
        path = _as_path(word, folder)
        if path and not path.exists():
            why = f"It should run {show(path)}, but that file is not there any more. It was probably moved or deleted."
            if moved := _moved(planner, path):
                fixes.append(Fix("file", "Use a file with the same name", f"There is one in {show(moved.parent)}. Look at it first, because it can be another program.", change(f"Point it to {show(moved)} in {place}", _swap(entry, word, str(moved)))))
            return why, [*fixes, *_from_point(planner, p), remove]

    from .snapshot import last_test
    last = last_test(planner.store, p)
    if not last or again and not (p["project"] and server["transport"] == "stdio"):          # a project's own program only starts when you press Test on it
        last = planner.test(p["id"])
    note = str(last.get("note") or "")
    if last["state"] == "ok":
        return f"It works right now. {note}", []
    if last["state"] == "unknown":
        return f"{note}.", []
    if last["state"] == "sign-in":
        header = next((h for h in server["headers"] if h.lower() == "authorization"), None)
        ask = [Fix("key", "Type a new key", f"It goes into {place}, where the old one is.", lambda made, value: _set(planner, made, p, entry, "headers" if "http_headers" not in entry else "http_headers", header, value, "Bearer " if str(server["headers"][header]).startswith("Bearer ") else ""),
                   ask={"label": "New key"})] if header else []
        return ("The key in its settings is no longer accepted." if header else "It works, but wants you to sign in. Do that inside the app that uses it, because the sign-in is kept there."), ask

    known = package(server, pinned_too=True)
    if match := re.search(r"needs a variable called (\w+)", note) or KEY_NAME.search(note):
        key = match.group(1)
        fixes.append(Fix("key", f"Type {key}", f"It is saved in {place}, next to the other settings of this server. Get it from the service this server connects to.",
                         lambda made, value: _set(planner, made, p, entry, "environment" if "environment" in entry or BY_ID[p["apps"][0]["id"]].mcp_style == "opencode" else "env", key, value), ask={"label": key}))
        return f"It wants {key}, a key it needs to do its work, and that is not set or not accepted.", [*fixes, *_from_point(planner, p), remove]
    if known and known["manager"] and re.search(r"404|E404|No matching version|notarget|not found in the package registry|No solution found|was not found in", note, re.I):
        why = f"The package it runs, {known['name']}, can’t be downloaded in the version its settings ask for."
        info = _newest(known)
        if info:
            fixes.append(Fix("version", f"Use version {info}", "That is the newest one there is.", change(f"Run {known['name']} {info} in {place}", _version(entry, known, info))))
        else:
            why = f"The package it runs, {known['name']}, does not exist any more."
        return why, [*fixes, *_from_point(planner, p), remove]
    if re.search(r"Unsupported engine|requires? Node|engine .node.|SyntaxError: Unexpected token|node:.*(not found|No such)", note, re.I):
        node = next((t for t in planner.store.tools if t["name"] in ("node", "nodejs") and planner.store.update_for(t) and not updates.blocked(t)), None)
        if node:
            fixes.append(Fix("update", "Update Node", f"From {node['version']} to {planner.store.update_for(node)['latest']}.", lambda made, value: made.absorb(planner.update({"ids": [node["id"]]}))))
        return "It needs a newer version of Node than the one it gets.", [*fixes, *_from_point(planner, p), remove]
    if re.search(r"Cannot find module|MODULE_NOT_FOUND|ERR_MODULE|ModuleNotFoundError|No module named|Cannot find package", note):
        why = "It starts, but a piece of code it needs is missing."
        if known and known["manager"] == "npm" and (kept := [d for d in planner.store.managers.get("npx", []) if d["name"] == known["name"] and not d["lock"]]):
            fixes.append(Fix("fresh", "Download it again", "Clears the copy npx kept, so the next start gets a complete one.", lambda made, value: made.absorb(planner.clear_npx({"ids": [d["id"] for d in kept]}))))
        elif setup := _project_setup(args, folder):
            what, argv, where = setup
            fixes.append(Fix("setup", "Install what it needs", f"Runs {what} in {show(where)}. That downloads the packages this project lists, and can run their install steps.", lambda made, value, seen=_lists(where): made.add(f"Run {what} in {show(where)}", made.command(argv, cwd=str(where), still=lambda: None if _lists(where) == seen else f"{show(where)} is not as it was when the steps were shown. Look again"))))
        return why, [*fixes, *_from_point(planner, p), remove]
    script = next((path for w in [command, *args] if (path := _as_path(w, folder)) and path.is_file()), None)
    if re.search(r"Permission denied|EACCES", note, re.I) and script and not os.access(script, os.X_OK) and inside(os.path.realpath(script), P.home):
        return f"This {system.COMPUTER} is not allowed to run {show(script)}.", [Fix("allow", "Allow it to run", "Changes one permission of that file, for your account only.",
            lambda made, value: made.add(f"Let {show(script)} run", {"op": "mode", "path": os.path.realpath(script), "mode": (os.stat(script).st_mode | 0o100) & 0o777})), remove]
    if server["transport"] != "stdio":
        local = on_this_computer(str(server["url"]))
        return (f"Nothing answers at its address on this {system.COMPUTER}. The program it belongs to is probably not open. Start that program, then test it again." if local
                else f"Its address does not answer. {note} If that lasts, the service may have moved or stopped."), [*_from_point(planner, p), remove]
    recent = _recent_update(planner, base, known)
    if recent:
        fixes.append(Fix("undo", f"Undo “{recent['title']}”", "That was the last change to something this server runs on. It is not certain that it is the cause.", lambda made, value: _undo(planner, made, recent["id"])))
    return f"It does not start properly. {note}", [*fixes, *_from_point(planner, p), *([] if p["project"] else [Fix("again", "Try once more", "Sometimes a download or a slow start is all it was.", lambda made, value: made.add("Start it once more", {"op": "nothing"}))]), remove]


def _swap(entry: dict[str, Any], old: str, new: str) -> dict[str, Any]:
    out = json.loads(json.dumps(entry))
    if isinstance(out.get("command"), list):
        out["command"] = [new if w == old else w for w in out["command"]]
    elif out.get("command") == old:
        out["command"] = new
    out |= {"args": [new if str(w) == old else w for w in out["args"]]} if out.get("args") else {}
    return out


def _version(entry: dict[str, Any], known: dict[str, Any], version: str) -> dict[str, Any]:
    words = [*entry["command"][1:]] if isinstance(entry.get("command"), list) else entry.get("args") or []
    old = str(words[known["index"]])
    return _swap(entry, old, f"{known['name']}@{version}" if known["manager"] == "npm" or "==" not in old else f"{known['name']}=={version}")


def _newest(known: dict[str, Any]) -> str | None:
    from .actions import lookup
    return (lookup(known["manager"], known["name"]) or {}).get("version") or None


def _set(planner: "Planner", made: "Plan", p: dict[str, Any], entry: dict[str, Any], field: str, name: str, value: str | None, prefix: str = "") -> None:
    from .actions import ActionError, show
    if not value or len(value) > 4000 or "\n" in value:
        raise ActionError("Type the key first")
    VAULT.learn(name, value, always=True)
    made.add(f"Save {name} in {show(p['path'])}", planner._mcp_op(p["path"], p["keys"], p["name"], {**entry, field: {**(entry.get(field) or {}), name: prefix + value}}))
    made.warn("It is written in that file the way your app needs it, in plain text. The panel never shows it.")


def _install(planner: "Planner", command: str, manager: str, name: str) -> Fix:
    return Fix("install", f"Install {command}", f"{scan_tools.LABEL[manager]} has it, in the package {name}." if name != command else f"{scan_tools.LABEL[manager]} has it.",
               lambda made, value: made.absorb(planner.install_package({"manager": manager, "name": name})))


def _as_path(word: str, folder: str) -> Path | None:
    """The file a word points to, if it looks like one."""
    if word.startswith(("-", "http:", "https:", "@")) or "$" in word or "{" in word or not (word.startswith(("/", "~/", "./", "../")) or SCRIPT.search(word) and "/" in word):
        return None
    return P.expand(word) if word.startswith("~/") else Path(os.path.normpath(os.path.join(folder, word)))


EVERYWHERE = {"dist", "build", "src", "lib", "libs", "bin", "out", "output", "app", "apps", "server", "servers", "packages", "package", "scripts", "script", "tools", "mcp", "mcp-server", "mcp_server", "node", "python", "js", "cjs", "esm", "main", "code", "projects", "dev", "work"}


def _moved(planner: "Planner", path: Path) -> Path | None:
    """The same file inside another known project folder. The more of the path is the same, the better.

    The name of the file alone says nothing, and neither do folders that every project has: another project's dist/index.js is another program."""
    hits: dict[int, set[Path]] = {}
    for project in [*planner.store.projects, *(str(Path(q).parent) for q in planner.store.projects)]:
        for size in range(min(5, len(path.parts) - 1), 0, -1):
            candidate = Path(project).joinpath(*path.parts[-size:])
            if candidate.is_file() and candidate != path and any(part.lower() not in EVERYWHERE for part in path.parts[-size:-1]):
                hits.setdefault(size, set()).add(candidate)
                break
    best = hits[max(hits)] if hits else set()
    return next(iter(best)) if len(best) == 1 else None


def _project_setup(args: list[str], folder: str) -> tuple[str, list[str], Path] | None:
    script = next((path for w in args if (path := _as_path(w, folder)) and path.is_file()), None)
    for place in script.parents if script else ():
        if not inside(os.path.realpath(place), P.home) or place == P.home or guard.lock_reason(str(place), os.path.realpath(place)):
            return None
        for lock, argv in (("bun.lock", ["bun", "install"]), ("bun.lockb", ["bun", "install"]), ("pnpm-lock.yaml", ["pnpm", "install"]), ("package-lock.json", ["npm", "ci"]), ("package.json", ["npm", "install"]), ("uv.lock", ["uv", "sync"])):
            if (place / lock).is_file() and which(argv[0]):
                return " ".join(argv), argv, place
    return None


def _lists(place: Path) -> tuple[str, dict[str, str]]:
    """Which folder this is, and which packages it asks for: that decides what an installer does there."""
    names = ("package.json", "package-lock.json", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "uv.lock", "pyproject.toml", ".npmrc")
    return os.path.realpath(place), {n: hashlib.sha256((place / n).read_bytes()).hexdigest() for n in names if (place / n).is_file()}


def _recent_update(planner: "Planner", command: str, known: dict[str, Any] | None) -> dict[str, Any] | None:
    """The latest change made here that touched what this server runs on, if it can still be undone."""
    names = {n.lower() for n in (command, (known or {}).get("name")) if n}
    names |= {t["name"].lower() for t in planner.store.tools if command in (t.get("bins") or [])}
    for entry in planner.activity.public(15):
        if entry["canUndo"] and not entry["undoes"] and entry["title"].startswith("Update") and any(re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", " ".join([entry["title"], *entry["steps"]]).lower()) for n in names):
            return entry
    return None


def _undo(planner: "Planner", made: "Plan", entry_id: str) -> None:
    part = planner.undo({"id": entry_id})
    made.absorb(part)
    made.undoes, made.left = part.undoes, part.left


def _from_point(planner: "Planner", p: dict[str, Any]) -> list[Fix]:
    """The settings it had in a restore point, when they were different then."""
    for known in points.all_points()[:8]:
        try:
            point = points.read(known["id"])
            row = next((r for r in points.compare(point, planner.store) if r["item"]["name"] == p["name"] and r.get("place") == p["id"] and r["state"] in ("changed", "missing") and not r["lock"]), None)
            if row and not points.missing_keys([row["item"]], point):
                return [Fix("point", f"Put back how it was on {known['time'][:10]}", f"From the restore point “{known['name']}”. Only this one item goes back.",
                            lambda made, value, point=point, row=row: planner._restore_one(made, row, point))]
        except points.PointError:
            continue
    return []


# ------------------------------------------------------------------ links that lead nowhere
def _link(planner: "Planner", p: dict[str, Any]) -> tuple[str, list[Fix]]:
    from .actions import ActionError, show
    path, fixes = Path(p["path"]), []
    remove = Fix("remove", "Take the link away", "It leads nowhere, so nothing is lost.", lambda made, value: made.absorb(planner.remove({"ids": [p["id"]]})))
    if p.get("link") and not path.is_symlink() and os.path.lexists(path):
        raise ActionError(f"There is something else in {show(path)} now, not that link. Press Rescan first")
    if not path.is_symlink():
        return p.get("problem") or "Its folder can’t be read.", [*_from_point(planner, p), remove]
    target = os.path.join(os.path.dirname(path), os.readlink(path))
    twin = next((q for q in planner.store.active if q["kind"] == p["kind"] and q["name"] == p["name"] and q["status"] == "ok" and not q["bundle"] and q["scope"] == "user" and not os.path.islink(q["path"])), None)
    if twin:
        def relink(made: "Plan", value: str | None) -> None:
            made.add(f"Point the link in {show(path.parent)} to {show(twin['path'])}", {"op": "stash", "path": str(path)}, {"op": "link", "path": str(path), "target": twin["path"]})
        fixes.append(Fix("relink", "Point it to the copy you still have", f"There is a good copy in {show(os.path.dirname(twin['path']))}.", relink))
    return f"This is only a link, and the folder it leads to, {show(os.path.normpath(target))}, is gone.", [*fixes, *_from_point(planner, p), remove]


# ------------------------------------------------------------------ commands
def _tool(planner: "Planner", p: dict[str, Any]) -> tuple[str, list[Fix]]:
    from .actions import ActionError
    from .safe_updates import main_command, own_command, starts
    command = own_command(p) or main_command(p)          # another program with the same name can come first in a Terminal
    why = p.get("problem") or (starts(command) if command else None)
    if not why:
        raise ActionError(f"Nothing seems to be wrong with {p['name']}: it starts")
    name, version = p.get("ref") or p["name"], p.get("version")
    if p.get("from_git"):          # from an address or folder of your own: the public package with the same name can be somebody else's
        return (why if why.endswith(".") else why + ".") + " It did not come from the public list, so install it again the way you did the first time.", [Fix("remove", "Uninstall it", "If you don’t need it any more.", lambda made, value: made.absorb(planner.remove({"ids": [p["id"]]})))] if not p["lock"] else []
    argv = {"brew": ["brew", "reinstall", "--formula", name], "cask": ["brew", "reinstall", "--cask", name], "npm": ["npm", "install", "-g", f"{name}@{version}" if version else name],
            "pnpm": ["pnpm", "add", "-g", f"{name}@{version}" if version else name], "bun": ["bun", "add", "-g", f"{name}@{version}" if version else name], "uv": ["uv", "tool", "install", "--force", "--reinstall", name],
            "pipx": ["pipx", "reinstall", name], "cargo": ["cargo", "install", "--locked", "--force", name]}.get(p["manager"])
    fixes = []
    if argv and which(argv[0]):
        from .actions import GROUP_OF

        def again(made: "Plan", value: str | None) -> None:
            made.refresh, made.only, made.undo = ("tools", "ai"), {GROUP_OF[p["manager"]]}, "none"
            made.add(f"Install {p['name']} again with {scan_tools.LABEL[p['manager']]}", made.command(argv, notes=made.notes, **({"there": lambda: not starts(command)} if command else {})))
        fixes.append(Fix("reinstall", "Install it again", "Its settings stay. This usually helps after Python or Node was updated or removed.", again))
    if p["manager"] in ("uv", "pipx", "npm", "pnpm", "bun", "cargo", "brew") and not p["lock"]:
        fixes.append(Fix("remove", "Uninstall it", "If you don’t need it any more.", lambda made, value: made.absorb(planner.remove({"ids": [p["id"]]}))))
    return why if why.endswith(".") else why + ".", fixes


# ------------------------------------------------------------------ settings files that can't be read
def _settings(planner: "Planner", file: str) -> tuple[str, list[Fix], dict[str, Any]]:
    from .actions import ActionError, show
    path = str(P.expand(file))
    row, kind = next((u for u in planner.store.unread if u["path"] == path), None), "toml" if path.endswith(".toml") else "json"
    try:                                                     # somebody can have put it right since the scan
        fine = bool(row) and loads(read_raw(path) or "", kind) is not None and os.path.exists(path)
    except (ConfigError, OSError):
        fine = False
    if not row or fine:
        raise ActionError("That file can be read again. Press Rescan")
    me = {"name": os.path.basename(path), "kind": "file", "id": path, "project": None, "lock": None, "apps": []}
    fixes = []
    held = scan_ai.file_lock(path, None)
    copy = None if held else _good_copy(planner, path)
    if copy and (word := _near_protected(read_raw(path) or "", read_raw(copy[1]) or "")):
        held, copy = f"It has {word} settings that are different in the copy the panel kept, and {guard.kept(word)}", None
    if copy:
        when, source = copy
        fixes.append(Fix("copy", f"Put back the copy from {when}", "The panel kept it before a change it made. The file as it is now moves to the backup folder, and you can undo this.",
                         lambda made, value: made.add(f"Put the copy from {when} in the place of {show(path)}", {"op": "sync", "path": path, "files": [{"rel": "", "src": source, "blob": hashlib.sha256(Path(source).read_bytes()).hexdigest(), "mode": 0o600}], "remove": []})))
    return f"{show(path)} has a mistake in it, so your apps can’t read it either: {row['problem']}. This often comes from a missing comma or quote after editing it by hand.{f' The panel can’t put an earlier copy back. {held}.' if held else ''}", fixes, me


def _near_protected(now: str, then: str) -> str | None:
    """The protected name when anything differs in or close behind a line about it. The file can't be read, so nobody can tell where its part ends."""
    a, b = now.splitlines(), then.splitlines()
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag != "equal" and (word := guard.protected(*(line for lines, start, end in ((a, i1, i2), (b, j1, j2)) for line in lines[max(0, start - 40):end + 2]))):
            return word
    return None


def _good_copy(planner: "Planner", path: str) -> tuple[str, str] | None:
    """The newest readable copy of a settings file that the panel kept."""
    kind = "toml" if path.endswith(".toml") else "json"
    for folder in sorted(P.backups.glob("*T*-*"), reverse=True)[:200] if P.backups.is_dir() else ():
        for op in reversed((planner.activity.read(folder.name) or {}).get("undo") or []):
            original = op.get("original")
            if op.get("file") == path and original and (text := read_raw(original)):
                if op.get("whole") != hashlib.sha256(text.encode()).hexdigest():
                    continue                                 # only a part of it was written, even when that part can be read. Copies of before 0.11 do not say, so those are for somebody to look at
                try:
                    loads(text, kind)
                except ConfigError:
                    continue
                return f"{folder.name[:4]}-{folder.name[4:6]}-{folder.name[6:8]}", str(original)
    return None

