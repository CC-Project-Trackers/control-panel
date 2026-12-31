"""Restore points: the whole AI and developer setup at one moment, to go back to or to set up a new Mac with.

A point is one JSON file that lists every skill, agent, rule, server, plugin, extension, tool and settings file. File contents
are stored once each, by their checksum, and shared between points. Keys are never in a point (see keys.py).
"""

from __future__ import annotations

from datetime import datetime, timezone
from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
from typing import Any, Callable, Iterator
import zipfile

from . import guard, keys, scan_tools, system
from .apps import APPS, BY_ID, canonical, installed, which
from .configio import ConfigError, edited, get_entry, load, loads
from .paths import P, Shared, inside, is_dataless, private_dir, read_text, write_private
from .redact import way, without_keys
from .scan_ai import digest

FORMAT = 1
FILES = ("skill", "agent", "command", "rule")
SKIP = {".venv", "venv", "node_modules", "__pycache__", ".git", ".DS_Store"}          # downloaded again by whatever needs them
MAX_FILE, MAX_IMPORT = 50_000_000, 2_000_000_000
SETTINGS = (                                                                         # nothing outside this list is ever written as a settings file
    ".claude/settings.json", ".claude/CLAUDE.md", ".claude/keybindings.json", ".codex/config.toml", ".codex/AGENTS.md", ".codex/hooks.json",
    ".cursor/hooks.json", ".grok/config.toml", ".grok/GROK.md", ".gemini/GEMINI.md", ".gemini/config/hooks.json", ".config/opencode/opencode.json",
    ".config/opencode/AGENTS.md", ".copilot/mcp-config.json", "Library/Application Support/Code/User/settings.json",
    "Library/Application Support/Code/User/keybindings.json", "Library/Application Support/Cursor/User/settings.json",
    "Library/Application Support/Cursor/User/keybindings.json", "Library/Application Support/Antigravity IDE/User/settings.json",
    ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bashrc", ".bash_profile", ".profile", ".gitconfig", ".npmrc", ".config/topgrade.toml", ".config/ghostty/config",
    ".config/starship.toml", ".tmux.conf",
)
_MAC_SUPPORT = "Library/Application Support/"
if system.LINUX:
    SETTINGS = (*(s.replace(_MAC_SUPPORT, f"{system.SUPPORT}/") for s in SETTINGS), ".bash_aliases")
_setup = "setup" if system.LINUX else "Mac setup"
REF = re.compile(r"[A-Za-z0-9][\w.@/-]*")
MANAGERS = ("brew", "cask", "npm", "pnpm", "bun", "uv", "pipx", "cargo", "dotnet", "apt", "snap", "flatpak")


class PointError(Exception):
    pass


_busy = Shared("points")                                 # a point that is being saved is not on the list yet, so deleting another one has to wait, also in another open panel


# ------------------------------------------------------------------ what is on the Mac now
def tree(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Every file under a folder (or the file itself): name inside it, checksum, permissions. Second: what is left out, which is downloaded packages, very large files, files that are only in iCloud and what can't be read."""
    if path.is_file():
        return ([row], []) if (row := _file(path, "")) else ([], [path.name])
    rows, left = [], []
    unread = lambda error: left.append(os.path.relpath(error.filename, path))  # noqa: E731
    for folder, folders, names in os.walk(path, onerror=unread):
        here = Path(folder)
        left += [str((here / f).relative_to(path)) for f in folders if f in SKIP and f not in ("__pycache__", ".git")]
        links = [f for f in folders if (here / f).is_symlink()]
        folders[:] = sorted(f for f in folders if f not in SKIP and f not in links)
        for rel in (str((here / n).relative_to(path)) for n in sorted([*names, *links]) if n not in SKIP):
            try:
                row = _file(path / rel, rel)
            except OSError:                                  # it can't be read, or it was just taken away
                row = {}
            if row:
                rows.append(row)
            else:
                left.append(rel)
    return rows, left


def _file(path: Path, rel: str) -> dict[str, Any]:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) and rel:
        return {"rel": rel, "link": os.readlink(path)}
    if not stat.S_ISREG(os.stat(path).st_mode) or is_dataless(path) or info.st_size > MAX_FILE:
        return {}
    return {"rel": rel, "sha": hashlib.sha256(path.read_bytes()).hexdigest(), "mode": stat.S_IMODE(os.stat(path).st_mode)}


def _key(item: dict[str, Any]) -> str:
    """The same for the same thing on any Mac: paths count from the home folder."""
    return digest(item["type"], *(item.get(k) for k in ("name", "path", "project", "app", "ref", "manager")), json.dumps(item.get("keys")))


def current(store: Any) -> Iterator[dict[str, Any]]:
    """Everything a point can hold, without contents. `place` is the panel's id for it, `lock` why the panel won't change it."""
    for p in store.active:
        if p["bundle"]:
            continue
        base = {"name": p["name"], "project": P.tilde(p["project"]) if p["project"] else None, "place": p["id"], "lock": p["lock"], **({"cloud": True} if p["status"] == "cloud" else {})}
        if p["kind"] in FILES:
            linked = os.path.islink(p["path"])
            came = {k: p.get(at) for k, at in (("source", "source"), ("url", "url"), ("branch", "branch"), ("path", "repo_path"), ("hash", "repo_hash"))} if p["kind"] == "skill" and not linked and (p.get("url") or p.get("via") == "Installed with the skills CLI (npx skills)") else None
            yield {**base, "type": p["kind"], "path": P.tilde(p["path"]), **({"link": P.tilde(os.readlink(p["path"]))} if linked else {}), **({"came": came} if came else {})}          # from the home folder, which is another one on another computer
        elif p["kind"] == "mcp" and p.get("keys"):
            yield {**base, "type": "mcp", "path": P.tilde(p["path"]), "keys": [P.tilde(k) for k in p["keys"]]}
        elif p["kind"] == "plugin" and REF.fullmatch(str(p.get("plugin"))):
            yield {**base, "type": "plugin", "app": p["apps"][0]["id"], "ref": p["plugin"], "version": p.get("version"), "scope": p.get("plugin_scope"), "enabled": None if p.get("unsure") else p["enabled"]}
        elif p["kind"] == "extension":
            yield {**base, "type": "extension", "app": p["apps"][0]["id"], "ref": p["extension"], "version": p.get("version")}
    for t in store.tools:
        if t["manager"] in MANAGERS and t.get("on_request", True) and not (system.LINUX and t["lock"]):
            yield {"type": "tool", "name": t["name"], "project": None, "place": t["id"], "lock": t["lock"], "manager": t["manager"], "ref": t.get("ref") or t["name"], "version": t.get("version"), **({"elsewhere": True} if t.get("from_git") else {"public": True}), **({"added": added} if (added := _added(t)) else {})}
    for rel in SETTINGS:
        if P.expand(rel).is_file():
            yield {"type": "settings", "name": os.path.basename(rel), "project": None, "place": None, "lock": None, "path": "~/" + rel}


def _added(tool: dict[str, Any]) -> list[str]:
    """The names of what somebody put into a Python tool besides itself. An address or a folder can be private, so only the name is kept."""
    return sorted({m[0] if (m := re.match(r"[A-Za-z0-9][\w.-]*", str(w))) else "a folder of your own" for w in [*(tool.get("injected") or ()), *(tool.get("with") or ())]})


def marketplaces() -> dict[str, dict[str, Any]]:
    try:
        known = load(P.expand(".claude/plugins/known_marketplaces.json"))
    except ConfigError:
        return {}
    plain = lambda v: without_keys(v) if isinstance(v, str) else None  # noqa: E731
    return {name: {k: text for k, v in m["source"].items() if (text := plain(v))} for name, m in known.items() if isinstance(m, dict) and isinstance(m.get("source"), dict)} if isinstance(known, dict) else {}


# ------------------------------------------------------------------ saving
def blob(sha: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise PointError("This restore point is damaged")
    return P.points / "files" / sha[:2] / sha


def _store(data: bytes, made: set[str] | None = None) -> str:
    """`made` collects what was not there before."""
    sha = hashlib.sha256(data).hexdigest()
    path = blob(sha)
    if not _whole(sha):                                   # one that was cut off or damaged is written again
        if made is not None and not path.exists():
            made.add(sha)
        private_dir(P.points / "files")
        private_dir(path.parent)
        write_private(path, data)
    return sha


def _whole(sha: str) -> bool:
    try:
        return hashlib.sha256(blob(sha).read_bytes()).hexdigest() == sha
    except OSError:
        return False


# ---- taking the keys out of files
_NOT_TEXT = "it can’t be read as text, and there is a key in it"


def _way(item: dict[str, Any], rel: str) -> dict[str, bool]:
    how = way(os.path.basename(rel or item["path"]))
    settings = how.pop("own") or item["type"] == "settings" and item["name"] != "keybindings.json"
    return {**how, "settings": settings, "code": how["code"] and not settings}


def _masked(item: dict[str, Any], rel: str, data: bytes, found: keys.Found) -> bytes | None:
    """The contents of a file with markers in the place of keys. None when there is a key in it that can't be taken out, so that the file has to stay out."""
    try:
        text = data.decode()
        if b"\0" in data:
            raise UnicodeError
    except UnicodeError:                                  # a picture, or text in another alphabet: only looked through
        wide = [data.decode(kind, errors="replace") for kind in ("utf-16-le", "utf-16-be") if data[:4].count(0) or data[:2] in (b"\xff\xfe", b"\xfe\xff")]
        some = data[:65_536] + data[-65_536:]
        readable = sum(32 <= b < 127 or b in (9, 10, 13) for b in some) > .9 * len(some)          # a long text with an odd letter in it
        views = [data.decode("latin-1").replace("\0", "\n"), *wide] if len(data) < 2_000_000 or readable or way(os.path.basename(rel or item["path"]))["env"] else wide if data[:2] in (b"\xff\xfe", b"\xfe\xff") else []          # what else is larger is a picture or a program
        text = data.decode("latin-1")
        seen: keys.Found = {}
        for view in views:
            keys.mask_text(view, seen, **{**_way(item, rel), "prose": False})
        return None if seen or any(v in part for v in keys.everywhere(found) for part in [text, *views]) else data
    out = keys.mask_text(text, found, **_way(item, rel))
    if item["type"] == "settings" and (out := _servers_masked(item, out, found)) is None:
        return None
    return out.encode()


def _servers_masked(item: dict[str, Any], text: str, found: keys.Found) -> str | None:
    """A settings file is read once more the way an app does, because a key can stand anywhere in a server's entry."""
    for _ in range(3):
        try:
            servers = _parsed(item, keys.readable(text))[1]
        except ConfigError:
            return text if item["path"][2:] not in _files()[0] else None
        left: keys.Found = {}
        for name, entry in servers.items() if isinstance(servers, dict) else ():
            mine: keys.Found = {}
            masked = keys.mask_entry(entry, mine)
            if any(not keys._telling(k["value"]) for k in mine.values()) and keys.NUMBER not in json.dumps(masked):          # an everyday word can also stand somewhere else in the file, where it is no key
                try:
                    text = edited(text, "toml" if item["path"].endswith(".toml") else "json", [str(table_of(item))], name, keys.mask_entry(entry, found))
                except ConfigError:
                    return None
                left["again"] = {}
            else:
                left |= mine
        if not left:
            return text
        text = keys.swap_quoted(text, {k: v for k, v in left.items() if v}, found)
    return None


def _still(path: Path) -> bytes:
    """The contents of a file that nobody was writing just then."""
    for _ in range(4):
        before = path.stat()
        raw, after = path.read_bytes(), path.stat()
        if (before.st_mtime_ns, before.st_size) == (after.st_mtime_ns, after.st_size) and len(raw) == after.st_size:
            return raw
        time.sleep(0.05)
    raise OSError(f"{path.name} kept changing")


def _keep_files(item: dict[str, Any], found: keys.Found, made: set[str]) -> list[str]:
    """Reads and keeps every file of an item. Gives back the ones that had to stay out because of a key."""
    root = P.expand(item["path"])
    rows, item["left_out"] = tree(root)
    if "." in item["left_out"]:                           # an empty list would later mean that everything in it was added since
        raise PermissionError(f"{root} can't be opened")
    kept, unsafe = [], []
    for row in rows:
        if "link" not in row:
            raw = _still(root / row["rel"] if row["rel"] else root)
            data = _masked(item, row["rel"], raw, found)
            if data is None:
                unsafe.append(row["rel"] or item["name"])
                continue
            if data != raw:
                row["fill"] = True
            row["sha"], row["blob"] = hashlib.sha256(raw).hexdigest(), _store(data, made)
        kept.append(row)
    item["files"] = kept
    item["left_out"] += unsafe
    return unsafe


def _again(items: list[dict[str, Any]], found: keys.Found, made: set[str]) -> list[str]:
    """A key that was only recognised later on can also be in a file that was kept before that. Those are written again without it."""
    out, old = [], set()
    for item in items:
        rows = []
        for row in item.get("files", ()):
            if "blob" in row and (data := blob(row["blob"]).read_bytes()) and any(v.encode() in data for v in keys.everywhere(found)):
                clean = _masked(item, row["rel"], data, found)
                old.add(row["blob"])
                if clean is None:
                    out.append(f"{row['rel'] or item['name']} in {item['name']} ({_NOT_TEXT})")
                    item["left_out"] = [*(item.get("left_out") or []), row["rel"]]
                    continue
                row = {**row, "blob": _store(clean, made), "fill": True}
            rows.append(row)
        if "files" in item:
            item["files"] = rows
    for sha in old & made - {r.get("blob") for i in items for r in i.get("files", ())}:
        blob(sha).unlink(missing_ok=True)                 # it was only just written, with the key in it
    return out


def save(store: Any, name: str, log: Callable[[str], None] = lambda text: None) -> dict[str, Any]:
    with _busy:
        return _save(store, name, log)


def _outside(item: dict[str, Any]) -> bool:
    """Whether it is somewhere a point can't hold, because on another computer that place means nothing."""
    return any(text and not text.startswith("~") for text in (item.get("path"), item["project"]))


def _save(store: Any, name: str, log: Callable[[str], None]) -> dict[str, Any]:
    store.refresh("ai")                                    # an app can have added a server or skill since the last look, and the list has to fit the files
    name = re.sub(r"\s+", " ", name).strip()[:80] or datetime.now().strftime("%B %-d, %Y")
    items: dict[str, dict[str, Any]] = {}
    found: keys.Found = {}
    where: dict[str, set[str]] = {}
    made: set[str] = set()
    missed, unseen = [], []
    for item in sorted(current(store), key=lambda i: i["type"] not in ("mcp", "settings")):          # so keys found in settings are also recognised elsewhere
        before = set(found)
        if _outside(item):
            missed.append(f"{item['name']} ({item['project'] or item['path']} is outside your home folder)")
            continue
        if item.pop("cloud", None):
            missed.append(f"{item['name']} (only in iCloud)")
            unseen.append(_key(item))
            continue
        try:
            if item["type"] in (*FILES, "settings") and "link" not in item:
                unsafe = _keep_files(item, found, made)
                if unsafe:
                    missed.append(f"{', '.join(unsafe[:3])}{' and more' if len(unsafe) > 3 else ''} in {item['name']} ({_NOT_TEXT})")
                big = [rel for rel in item["left_out"] if rel not in unsafe and os.path.basename(rel) not in SKIP]
                if big:
                    missed.append(f"{', '.join(big[:3])}{' and more' if len(big) > 3 else ''} in {item['name']} (very large, only in iCloud, or not readable)")
                if not item["files"] and not P.expand(item["path"]).is_dir():
                    unseen.append(_key(item))
                    continue
            elif item["type"] == "mcp":
                entry = _entry(item)
                if not isinstance(entry, dict):
                    missed.append(f"{item['name']} (not found in {item['path']})")
                    unseen.append(_key(item))
                    continue
                item["entry"] = keys.mask_entry(entry, found)
            elif item["type"] == "tool" and without_keys(str(item["ref"])) != str(item["ref"]):
                missed.append(f"{item['name']} (its address has a key in it)")
                continue
        except (OSError, ConfigError) as error:
            missed.append(f"{item['name']} ({'it can’t be opened' if isinstance(error, PermissionError) else type(error).__name__})")
            unseen.append(_key(item))
            continue
        for key_id in {k for k in found if k not in before} | keys.marks(item.get("entry")):
            where.setdefault(key_id, set()).add(item["path"])
        item["key"] = _key(item)
        kept = {k: v for k, v in item.items() if k not in ("place", "lock") and v not in (None, [], {})}
        if not _accepted(kept, *_files()):                   # one that could not be read back would make the whole point unusable
            missed.append(f"{item['name']} (a restore point can’t hold this one)")
            unseen.append(item["key"])
            continue
        items[item["key"]] = kept
    missed += _again(list(items.values()), found, made)
    log(f"Read {len(items)} items")
    lost = [k["name"] for key_id, k in found.items() if keys.KEYS.put(k["value"]) != key_id]
    if found:
        kept = len(found) - len(lost)
        log(f"Kept {kept} key{'s' if kept != 1 else ''} in your {system.COMPUTER}’s {system.KEYSTORE}")
    point = {"format": FORMAT, "id": secrets.token_hex(6), "name": name, "time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "machine": store.machine,
             "home": str(P.home), "items": list(items.values()), "sources": True, "marketplaces": marketplaces(), "missed": missed, "unseen": unseen, "lost": lost,
             "unread": [P.tilde(u["path"]) for u in getattr(store, "unread", ())] + [P.tilde(c) for c in getattr(store, "closed", ())], "unlisted": [w for w in (getattr(store, "warnings", None) or {}).get("tools", ()) if w.startswith("Could not list")],
             "keys": {key_id: {"name": k["name"], "where": sorted(where.get(key_id, ()))} for key_id, k in found.items()}}
    _write(point)
    try:
        read(point["id"])
    except PointError:
        (P.points / f"{point['id']}.json").unlink(missing_ok=True)
        raise
    return point


def gaps(point: dict[str, Any]) -> str | None:
    """What to say when the password store did not take every key."""
    lost = point.get("lost") or []
    return f"your {system.COMPUTER}’s {system.KEYSTORE} did not take {len(lost)} key{'s' if len(lost) != 1 else ''} ({', '.join(lost[:4])}{'…' if len(lost) > 4 else ''}), so the restore point can’t bring {'those' if len(lost) != 1 else 'that one'} back" if lost else None


def _write(point: dict[str, Any]) -> None:
    private_dir(P.points)
    write_private(P.points / f"{point['id']}.json", json.dumps(point, ensure_ascii=False))


def read(point_id: str) -> dict[str, Any]:
    if not re.fullmatch(r"[0-9a-f]{12}", point_id):
        raise PointError("That restore point no longer exists")
    try:
        return _checked(json.loads((P.points / f"{point_id}.json").read_text(encoding="utf-8")))
    except (OSError, ValueError) as error:
        raise PointError("That restore point no longer exists") from error


def all_points() -> list[dict[str, Any]]:
    out = []
    for file in P.points.glob("*.json") if P.points.is_dir() else ():
        try:
            point = read(file.stem)
        except PointError as error:                          # shown, because it takes up space and somebody may count on it
            made = datetime.fromtimestamp(file.stat().st_mtime, timezone.utc).isoformat(timespec="seconds")
            out.append({"id": file.stem, "name": "A restore point that can’t be opened", "time": made, "machine": {}, "missed": [], "lost": [], "count": {}, "keys": 0, "bad": str(error)})
            continue
        count: dict[str, int] = {}
        for item in point["items"]:
            count[item["type"]] = count.get(item["type"], 0) + 1
        out.append({k: point.get(k) for k in ("id", "name", "time", "machine", "missed", "lost", "home", "brought")} | {"count": count, "keys": len(point["keys"])})
    return sorted(out, key=lambda p: p["time"], reverse=True)


def _uses(file: Path) -> tuple[set[str], set[str]]:
    """The stored files and keys a point needs. This also works for one that can't be opened, so that deleting another never takes them away."""
    try:
        text = file.read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        raise PointError(f"One of the restore points can’t be read ({error.strerror}), so nothing was deleted") from error
    try:
        named = set(json.loads(text)["keys"])
    except (ValueError, KeyError, TypeError):
        named = set(re.findall(r'"([0-9a-f]{20})"', text))
    return set(re.findall(r'"blob":\s*"([0-9a-f]{64})"', text)), {k for k in named if re.fullmatch(r"[0-9a-f]{20}", str(k))} | set(keys.MARK.findall(text))


def delete(point_id: str) -> None:
    with _busy:
        file = P.points / f"{point_id}.json"
        if not re.fullmatch(r"[0-9a-f]{12}", point_id) or not file.exists():
            raise PointError("That restore point no longer exists")
        blobs, marked = _uses(file)
        for other in P.points.glob("*.json"):                # all of them first, before anything goes
            if other != file:
                more, others = _uses(other)
                blobs, marked = blobs - more, marked - others
        file.unlink()
        for sha in blobs:
            blob(sha).unlink(missing_ok=True)
        keys.KEYS.forget(marked)


# ------------------------------------------------------------------ as one file, to take to another Mac
def cleaned(point: dict[str, Any]) -> tuple[dict[str, Any], dict[str, bytes]]:
    """A point and its files, ready to leave this computer. Everything is looked through once more, because an older version of the panel may have saved it."""
    found: keys.Found = {}
    items, files, missed = [], {}, list(point["missed"])
    for _ in range(2):                                    # the second time for keys that only turned up along the way
        items, files, missed = [], {}, list(point["missed"])
        for item in sorted(point["items"], key=lambda i: i["type"] not in ("mcp", "settings")):
            item = dict(item)
            if "entry" in item:
                item["entry"] = keys.mask_entry(item["entry"], found)
            if item["type"] == "tool" and without_keys(str(item.get("ref"))) != str(item.get("ref")):
                missed.append(f"{item['name']} (its address has a key in it)")
                continue
            rows = []
            for row in item.get("files", ()):
                if row.get("blob"):
                    try:
                        data = blob(row["blob"]).read_bytes()
                    except OSError as error:
                        raise PointError(f"The saved copy of {item['name']} is not there any more, so this restore point can’t be used as a file") from error
                    if hashlib.sha256(data).hexdigest() != row["blob"]:
                        raise PointError(f"The saved copy of {item['name']} is damaged, so this restore point can’t be used as a file")
                    clean = _masked(item, row["rel"], data, found)
                    if clean is None:
                        missed.append(f"{row['rel'] or item['name']} in {item['name']} ({_NOT_TEXT})")
                        item["left_out"] = [*(item.get("left_out") or []), row["rel"]]
                        continue
                    if clean != data:
                        row = {**row, "blob": hashlib.sha256(clean).hexdigest(), "fill": True}
                    files[row["blob"]] = clean
                rows.append(row)
            if "files" in item:
                item["files"] = rows
            items.append(item)
        if not found:
            break
    everything = [json.dumps(items, ensure_ascii=False).encode(), *files.values()]
    if any(value.encode() in data for value in keys.everywhere(found) for data in everything):
        raise PointError("A key could not be taken out of this restore point, so no file was made")
    more = {k: {"name": v["name"], "where": []} for k, v in found.items() if k not in point["keys"]}
    return {**point, "items": items, "missed": list(dict.fromkeys(missed)), "keys": {**point["keys"], **more}}, files


def export(point_id: str, folder: Path) -> Path:
    with _busy:
        point, files = cleaned(read(point_id))
    name = re.sub(r"[^\w .-]+", "", f"{point['name']}")[:60].strip() or f"{system.COMPUTER.capitalize()} setup"
    target = folder / f"{name}.macsetup"
    n = 2
    while target.exists():
        target, n = folder / f"{name} {n}.macsetup", n + 1
    with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as handle, zipfile.ZipFile(handle, "w", zipfile.ZIP_DEFLATED) as pack:
        pack.writestr("point.json", json.dumps(point, ensure_ascii=False))
        for sha, data in sorted(files.items()):
            pack.writestr(f"files/{sha}", data)
    return target


def bring_in(file: Path) -> dict[str, Any]:
    """Read a .macsetup file. Every checksum is checked; nothing in it is put anywhere until it is restored."""
    with _busy:
        return _bring_in(file)


def _bring_in(file: Path) -> dict[str, Any]:
    try:
        with zipfile.ZipFile(file) as pack:
            if sum(i.file_size for i in pack.infolist()) > MAX_IMPORT:
                raise PointError("That file is too large")
            point = _checked(_translated(json.loads(pack.read("point.json"))))
            for sha in {r["blob"] for i in point["items"] for r in i.get("files", ()) if r.get("blob")}:
                blob(sha)
                if _store(pack.read(f"files/{sha}")) != sha:
                    raise PointError("That file is damaged")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, zipfile.BadZipFile) as error:
        raise PointError(f"That is not a saved {_setup}, or it is damaged") from error
    if not (P.points / f"{point['id']}.json").exists():
        point["brought"] = True
        _write(point)
    return point


def from_here(point: dict[str, Any], machine: dict[str, str]) -> bool:
    """Whether a point is of this computer. Two computers can have the same name, so that only counts for a point from before they had a number of their own."""
    theirs = point["machine"]
    if re.fullmatch(r"[0-9a-f]{32}", str(theirs.get("id"))):
        return bool(theirs["id"] == machine["id"])
    return not point.get("brought") and theirs.get("name") == machine["name"] and str(theirs.get("os")).startswith("macOS") != system.LINUX and point.get("home") in (None, str(P.home))


def _translated(point: Any) -> Any:
    """A setup saved on a Mac can be opened on Ubuntu, and the other way round: apps keep the same settings there, in another folder."""
    if not isinstance(point, dict) or not isinstance(point.get("items"), list) or any(not isinstance(i, dict) for i in point["items"]):
        return point
    missed = point.get("missed") or [] if words_only(point.get("missed", [])) else []
    theirs, ours = (f"~/{_MAC_SUPPORT}", "~/.config/") if system.LINUX else ("~/.config/", f"~/{_MAC_SUPPORT}")
    known = {"~/" + s for s in SETTINGS} | {f"~/{f.path}" for a in APPS for f in (a.mcp, *a.extra.get("more_mcp", ())) if f}
    items, home = [], str(point.get("home") or "")
    other_system = str((point.get("machine") or {}).get("os") or "").startswith("macOS") == system.LINUX
    for item in point["items"]:
        path = item.get("path")
        if item.get("type") == "mcp" and home.startswith("/") and home != str(P.home):
            item = {**item, "entry": _moved(item.get("entry"), home, other_system)}
        if isinstance(item.get("link"), str) and home.startswith("/") and item["link"].startswith(home.rstrip("/") + "/"):          # as points were saved before
            item = {**item, "link": "~" + item["link"][len(home.rstrip("/")):]}
        if home.startswith("/") and home != str(P.home) and isinstance(item.get("files"), list):          # a link inside a skill can name the whole way to it
            item = {**item, "files": [{**r, "link": str(P.home) + r["link"][len(home.rstrip("/")):]} if isinstance(r, dict) and isinstance(r.get("link"), str) and r["link"].startswith(home.rstrip("/") + "/") else r for r in item["files"]]}
        if isinstance(path, str) and path not in known and ours + path.removeprefix(theirs) in known and path.startswith(theirs):
            item = {**item, "path": ours + path.removeprefix(theirs)}
            item["key"] = _key(item)
        foreign = item.get("type") == "settings" and isinstance(path, str) and item["path"] not in known and path.startswith((f"~/{_MAC_SUPPORT}", "~/.bash_aliases"))
        if foreign or item.get("type") in ("plugin", "extension") and item.get("app") in ("xcode", "buzz", "perplexity", "codestudio") and item["app"] not in BY_ID:
            continue
        if other_system and item.get("type") in (*FILES, "mcp") and _in_home(path) and isinstance(item.get("name"), str) and not _accepted(item, *_files()):          # for an app that does not exist here
            missed = [*missed, f"{item['name']} ({path}: no app on this {system.COMPUTER} looks there)"]
            continue
        items.append(item)
    return {**point, "items": items, "missed": missed}


def _moved(value: Any, home: str, other_system: bool) -> Any:
    """A server's settings name files in the other computer's home folder, and programs where its installer puts them."""
    if isinstance(value, dict):
        return {k: _moved(v, home, other_system) for k, v in value.items()}
    if isinstance(value, list):
        return [_moved(v, home, other_system) for v in value]
    if not isinstance(value, str):
        return value
    if value.startswith(home.rstrip("/") + "/"):
        value = str(P.home) + value[len(home.rstrip("/")):]
    elif other_system and (found := re.fullmatch(r"(?:/opt/homebrew/bin|/usr/local/bin|/home/linuxbrew/\.linuxbrew/bin|/usr/bin)/([\w.-]+)", value)) and not os.path.exists(value):
        value = found.group(1)
    return value


def _no_installer(manager: str, name: str) -> str | None:
    """Why a tool can't be installed here at all."""
    if (manager, name) == ("npm", "npm"):
        return "It comes with Node"
    if manager == "cask" and system.LINUX:
        return "It is a Mac app"
    if manager in ("apt", "snap", "flatpak") and not system.LINUX:
        return "It is an Ubuntu package"
    command = {"cask": "brew", "apt": "apt-get"}.get(manager, manager)
    if not which(command):
        return f"{scan_tools.LABEL['brew' if manager == 'cask' else manager]} is not on this {system.COMPUTER}"
    if system.LINUX and manager in ("npm", "pnpm") and scan_tools.needs_admin(manager):
        return f"{manager} here installs for every account, which needs your password. In Terminal: sudo {manager} {'install' if manager == 'npm' else 'add'} -g {name}"
    return None


def _files() -> tuple[set[str], set[str]]:
    """The settings files that can hold servers: for the whole computer, and in a project."""
    return {f.path for a in APPS for f in (a.mcp, *a.extra.get("more_mcp", ())) if f}, {a.project_mcp.path for a in APPS if a.project_mcp}


def _checked(point: Any) -> dict[str, Any]:
    """A point can come from another Mac, so everything in it is checked before it is used."""
    if not isinstance(point, dict) or point.get("format") != FORMAT or not re.fullmatch(r"[0-9a-f]{12}", str(point.get("id"))) or not isinstance(point.get("items"), list):
        raise PointError(f"That is not a saved {_setup} this panel can read")
    known = point.setdefault("keys", {})
    good = all(isinstance(point.get(k), str) for k in ("name", "time")) and isinstance(point.get("machine"), dict) and isinstance(point.setdefault("marketplaces", {}), dict)
    good = good and all(words_only(point.setdefault(k, [])) for k in ("missed", "lost", "unseen", "unread", "unlisted")) and isinstance(known, dict)
    # The markers of keys end up in commands to the password store, so nothing but a marker may pass here.
    good = good and all(re.fullmatch(r"[0-9a-f]{20}", str(k)) and isinstance(v, dict) and isinstance(v.get("name"), str) and words_only(v.get("where")) for k, v in known.items())
    if not good or not all(_accepted(item, *_files()) for item in point["items"]):
        raise PointError("That saved setup has something in it this panel does not accept")
    return point


def _in_home(text: Any) -> bool:
    return isinstance(text, str) and text.startswith("~/") and ".." not in text.split("/") and "\0" not in text


def _accepted(item: Any, app_files: set[str], project_files: set[str]) -> bool:
    """Whether one item of a point is something this panel writes itself, in a place it writes to."""
    if not isinstance(item, dict) or not all(isinstance(item.get(k), str) for k in ("name", "type", "key")) or not isinstance(item.get("link", ""), str):
        return False
    path, project, kind = item.get("path"), item.get("project"), item["type"]
    if path is not None and not _in_home(path) or project is not None and project != "~" and not _in_home(project):
        return False
    rows = item.get("files", [])
    if not isinstance(rows, list) or not all(isinstance(r, dict) and isinstance(r.get("rel"), str) and isinstance(r.get("link", ""), str) for r in rows):
        return False
    links = {r["rel"] for r in rows if "link" in r}
    for row in rows:
        parts = row["rel"].split("/")
        if row["rel"].startswith("/") or ".." in parts or "\0" in row["rel"] or "link" not in row and not re.fullmatch(r"[0-9a-f]{64}", str(row.get("blob"))):
            return False
        if any("/".join(parts[:n]) in links for n in range(1, len(parts))):          # it would be written through that link, to somewhere else
            return False
    if kind == "settings":
        return path in {"~/" + s for s in SETTINGS}
    if kind == "mcp":
        return words_only(item.get("keys")) and isinstance(item.get("entry"), dict) and path is not None and (path[2:] in app_files or bool(project) and path.removeprefix(f"{project}/") in project_files) and _table_ok(item["keys"], path[2:], path.removeprefix(f"{project}/") if project else None)
    if kind in FILES:
        return path is not None and any(fnmatchcase(rel, place) or fnmatchcase(rel, f"{place}/*") for rel in {path[2:], *([path.removeprefix(f"{project}/")] if project else [])} for place in _homes())
    if kind in ("plugin", "extension"):
        return item.get("app") in BY_ID and bool(REF.fullmatch(str(item.get("ref"))))
    return kind == "tool" and item.get("manager") in MANAGERS


def _homes() -> set[str]:
    """The folders where apps look for skills, agents, commands and rules, below the home folder or a project."""
    return {place.rstrip("/") for a in APPS for place in (*a.skills, *a.skills_reads, *a.project_skills, *a.project_skills_reads, *a.agents, *a.commands, *a.rules)}


def _table_ok(names: list[str], file: str, in_project: str | None) -> bool:
    """Whether this is the table that holds servers in this very file. Claude Code has one for each project in its own settings file."""
    tables = {f.key for a in APPS for f in (a.mcp, *a.extra.get("more_mcp", ())) if f and f.path == file} | {a.project_mcp.key for a in APPS if a.project_mcp and a.project_mcp.path == in_project}
    return len(names) == 1 and names[0] in tables or file == ".claude.json" and len(names) == 3 and names[0] == "projects" and (names[1] == "~" or _in_home(names[1])) and names[2] == "mcpServers"


def words_only(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


# ------------------------------------------------------------------ comparing
def _entry(item: dict[str, Any]) -> Any:
    return get_entry(load(P.expand(item["path"])), [str(P.expand(k)) if k == "~" or k.startswith("~/") else k for k in item["keys"]], item["name"])


def _same_entry(then: Any, now: Any) -> bool:
    if keys.mask_entry(now, {}) == then:
        return True
    try:
        return keys.fill(then) == now
    except keys.KeyMissing:                            # from another Mac: all that can be said is that everything but the key is the same
        blank = lambda entry: keys.MARK.sub("", json.dumps(entry, sort_keys=True))  # noqa: E731
        return blank(then) == blank(keys.mask_entry(now, {}))


def is_same(then: Any, now: Any) -> bool:
    """The same, but only when it is certain that its keys are the same as well."""
    try:
        return keys.fill(then) == now
    except keys.KeyMissing:
        return False


def came_from(item: dict[str, Any]) -> dict[str, Any] | None:
    """Where a skill came from when the point was made. A point can come from somebody else, so only what the panel could have written itself counts."""
    came = item.get("came")
    if not isinstance(came, dict) or not re.fullmatch(r"https://[\w./~+-]+", str(came.get("url"))) or not re.fullmatch(r"[0-9a-f]{40}", str(came.get("hash"))) or not all(isinstance(came.get(k, ""), str) or came[k] is None for k in ("source", "branch", "path")):
        return None
    path, branch = came.get("path") or "", came.get("branch")
    return None if path.startswith(("/", "-")) or ".." in path.split("/") or branch and not re.fullmatch(r"\w[\w./-]*", branch) else {k: came.get(k) for k in ("source", "url", "branch", "path", "hash")}


def target(item: dict[str, Any]) -> str:
    """Where a saved link leads on this computer."""
    link = str(item["link"])
    return str(P.home) + link[1:] if link.startswith("~/") else link


def _with_keys(row: dict[str, Any], name: str) -> str | None:
    """The checksum a file has with the keys that are in the Keychain now, which can be newer than the ones it was saved with."""
    try:
        return hashlib.sha256(keys.fill_file(blob(row["blob"]).read_text(encoding="utf-8"), name).encode()).hexdigest() if row.get("fill") else None
    except (OSError, keys.KeyMissing, keys.KeyUnfit):
        return None


def changed_files(item: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    """What has to be written again, and what is there now but was not then."""
    root = P.expand(item["path"])
    now = {r["rel"]: r for r in tree(root)[0]} if root.exists() else {}
    then = {r["rel"]: r for r in item.get("files", ())}
    # A file with a key in it stays closed to other accounts when it goes back, so that is no difference.
    mode = lambda a, b: a.get("mode") == b.get("mode") or bool(a.get("fill") and a.get("mode") and b.get("mode")) and b["mode"] & 0o700 == a["mode"] & 0o700 and not b["mode"] & ~a["mode"]  # noqa: E731
    same = lambda a, b: a.get("link") == b.get("link") and mode(a, b) and b.get("sha") in (a.get("sha"), _with_keys(a, os.path.basename(a["rel"] or item["path"])))  # noqa: E731
    left = item.get("left_out") or []                     # it was there then too, but the point does not hold it
    return [r for rel, r in then.items() if rel not in now or not same(r, now[rel])], [rel for rel in now if rel not in then and not any(inside(rel, part) for part in left)]


def compare(point: dict[str, Any], store: Any) -> list[dict[str, Any]]:
    """Every difference between a point and this Mac: missing now, changed since, or added since."""
    here = {_key(i): i for i in current(store)}
    rows = []
    for item in point["items"]:
        now, state, note, lock = here.pop(item["key"], None), None, "", None
        kind = item["type"]
        if item.get("project") and not P.expand(item["project"]).is_dir():
            state, lock = "missing", f"The project folder {item['project']} is not on this {system.COMPUTER}"
        elif kind in (*FILES, "settings"):
            root = P.expand(item["path"])
            if not os.path.lexists(root):
                state = "missing"
            elif "link" in item:
                state = None if root.is_symlink() and os.readlink(root) == target(item) else "changed"
                note = "It was a link then" if state else ""
            elif root.is_symlink() and kind != "settings":
                state, note = "changed", "It is a link now"
            else:
                write, extra = changed_files(item)
                if "." in (item.get("left_out") or ()) or kind == "skill" and not item.get("files"):          # saved by a version that did not notice: an empty list is not an empty skill
                    lock = "It could not be read when the restore point was made, so nobody can tell how it was then"
                if root.is_dir() and "." in tree(root)[1]:
                    lock = f"{item['path']} can’t be opened now"
                state = "changed" if (write or extra) and not (kind == "settings" and _only_servers(item)) else None
                if state and any(not blob(r["blob"]).exists() for r in write if r.get("blob")):
                    lock = "Its saved copy is not there any more"
                note = f"{len(write) + len(extra)} file{'s' if len(write) + len(extra) != 1 else ''} differ{'s' if len(write) + len(extra) == 1 else ''}" if kind == "skill" else ""
        elif kind == "mcp":
            try:
                entry = _entry(item)
            except ConfigError:
                state, lock = "changed", f"{item['path']} can’t be read"
            else:
                state = "missing" if entry is None else None if _same_entry(item["entry"], entry) else "changed"
        elif not now:
            state = "missing"
            if kind in ("plugin", "extension") and not installed(BY_ID[item["app"]]):
                lock = f"{BY_ID[item['app']].name} is not on this {system.COMPUTER}"
            elif kind == "tool":
                lock = _no_installer(item["manager"], str(item.get("ref") or item["name"]))
        elif kind == "plugin" and item.get("enabled") is not None and now.get("enabled") is not None and now["enabled"] != item["enabled"]:          # without it nobody could tell
            state, note = "changed", "It was switched on then" if item.get("enabled") else "It was switched off then"
        elif kind == "tool" and item.get("version") and now.get("version") != item["version"]:
            state, note = "version", f"{now.get('version')} now, {item['version']} then"
            lock = f"{'Homebrew' if item['manager'] in ('brew', 'cask') else 'Ubuntu'} only offers its current version" if item["manager"] in ("brew", "cask", "apt", "snap", "flatpak") else None
        if state and kind == "settings" and table_of(item) and not lock and (item.get("files") or [{}])[0].get("blob"):
            try:
                trimmed(item, set())
            except (PointError, OSError) as error:
                lock = str(error) if isinstance(error, PointError) else "Its saved copy can’t be read"
        if state:
            rows.append({"key": item["key"], "state": state, "item": item, "place": now and now["place"], "note": note, "lock": lock or (now or {}).get("lock") or _locked(item) or _elsewhere(item) or protected(item, state)})
    for key, item in here.items():
        if item["type"] != "settings" and not _outside(item):          # those were never in a point, so nobody can tell when they came
            unsure = key in point["unseen"] or any(item.get("path") and inside(P.expand(item["path"]), P.expand(u)) for u in point.get("unread") or ()) or item["type"] == "tool" and any(_label(item["manager"]) in str(w) for w in point.get("unlisted") or ())          # it was there, or could not be looked at, when the point was made
            rows.append({"key": key, "state": "added", "item": item, "place": item["place"], "note": "", "lock": item["lock"] or ("The restore point could not hold it, so nobody can tell how it was then" if unsure else None)})
    return rows


def _label(manager: str) -> str:
    from .actions import GROUP_OF
    group = GROUP_OF.get(manager, manager)
    return scan_tools.LABEL.get(manager if group == "macapp" else group, group)


def _elsewhere(item: dict[str, Any]) -> str | None:
    """Why something can't go back: a folder on the way is a link to a place that other projects or apps use as well."""
    if item["type"] not in (*FILES, "mcp") or item.get("project") and not inside(item["path"], item["project"]):          # Claude Code keeps servers of a project in its own file
        return None
    place = P.expand(item["path"])
    root, real = P.expand(item["project"]) if item.get("project") else P.home, os.path.realpath(place if item["type"] == "mcp" and os.path.lexists(place) else place.parent)          # a settings file can be a link itself
    return None if inside(real, os.path.realpath(root)) else f"{os.path.dirname(item['path'])} is a link to {P.tilde(real)} now, which others can use too"


def _locked(item: dict[str, Any]) -> str | None:
    """What the scan goes by, for something that is not here now: its name, where it goes, and what a server starts."""
    server = canonical(item["entry"]) if isinstance(item.get("entry"), dict) else {"command": None, "url": None, "args": []}
    return guard.lock_reason(item["name"], item.get("ref"), item.get("path"), item.get("project"), *(str(w) for w in (server["command"], server["url"], *server["args"]) if w))


def ticked(rows: list[dict[str, Any]], wanted: set[str]) -> dict[str, set[str]]:
    """Which servers go back, by settings file. A protected one has no tick, and comes back with its file when that is gone."""
    gone, out = {r["item"]["path"] for r in rows if r["item"]["type"] == "settings" and r["state"] == "missing"}, {}  # type: ignore[var-annotated]
    for r in rows:
        if r["item"]["type"] == "mcp" and r["state"] != "added" and (r["item"]["path"] in gone if r["lock"] else r["key"] in wanted):
            out.setdefault(r["item"]["path"], set()).add(r["item"]["name"])
    return out


def trimmed(item: dict[str, Any], ticked: set[str]) -> str:
    """The saved text of a settings file, without the servers that are not ticked. Those stay out, and so do their keys."""
    text, table = blob(item["files"][0]["blob"]).read_text(encoding="utf-8", errors="surrogateescape"), table_of(item)
    kind = "toml" if item["path"].endswith(".toml") else "json"
    numbers: dict[str, str] = {}

    def hold(m: re.Match[str]) -> str:                       # a key that was a number has a marker without quotes, which no settings file can hold
        numbers[number := f"9{len(numbers):03d}{secrets.randbelow(10 ** 11):011d}"] = m[2]
        return m[1] + number
    text = re.sub(r"(?<=[:=,\[])(\s*)(\{\{key:[0-9a-f]{20}\}\})(?=\s*(?:[,}\]#]|$))", hold, text, flags=re.M)
    try:
        servers = loads(text, kind).get(table) if table else None
        for name in [n for n in servers if n not in ticked] if isinstance(servers, dict) else ():
            text = edited(text, kind, [str(table)], name, remove=True)
    except (ConfigError, AttributeError):
        pass                                              # looked at below
    for number, mark in numbers.items():
        text = text.replace(number, mark)
    try:
        left = _servers_in(item, text)
    except ConfigError:                                   # a mistake in the file, so nobody can tell what is in it
        left = {}
    if set(left) - ticked:
        raise PointError(f"The servers in {item['path']} are written in a way that the panel can’t take apart, so change that file by hand")
    return text


def _servers_in(item: dict[str, Any], text: str) -> dict[str, Any]:
    servers = _parsed(item, keys.readable(text))[1]
    return servers if isinstance(servers, dict) else {}


def told_apart(item: dict[str, Any], entries: dict[str, Any]) -> set[str]:
    """Which of these servers can go back the way they are written in the file. One with a key that is written differently there, as with a backslash in it, is put together from its own entry."""
    try:
        servers = _servers_in(item, blob(item["files"][0]["blob"]).read_text(encoding="utf-8", errors="surrogateescape"))
    except ConfigError:
        return set(entries)
    return {name for name, entry in entries.items() if keys.marks(servers.get(name)) <= keys.marks(entry)}


def missing_keys(items: list[dict[str, Any]], point: dict[str, Any], ticked: dict[str, set[str]] | None = None) -> dict[str, dict[str, Any]]:
    """Keys these items need that this Mac's Keychain does not have, as when the point comes from another Mac.
    `ticked` are the servers that go back in each settings file. A server has a tick and keys of its own, so the file does not ask for those of the others."""
    need = set()
    for item in items:
        need |= keys.marks(item.get("entry"))
        if item["type"] == "settings" and table_of(item) and item.get("files"):
            if item["files"][0].get("blob") and blob(item["files"][0]["blob"]).exists():
                own = {i["name"]: i["entry"] for i in point.get("items", ()) if i["type"] == "mcp" and i["path"] == item["path"] and i["name"] in (ticked or {}).get(item["path"], ())}
                need |= set(keys.MARK.findall(trimmed(item, told_apart(item, own)))) | keys.marks(own)
            continue
        for row in item.get("files", ()):
            if row.get("fill") and blob(row["blob"]).exists():
                need |= set(keys.MARK.findall(blob(row["blob"]).read_text(encoding="utf-8")))
    return {k: point["keys"].get(k) or {"name": "a key", "where": []} for k in sorted(need) if keys.KEYS.get(k) is None}


def _both(item: dict[str, Any]) -> tuple[str, str] | None:
    """The text of a settings file then and now, both with markers in the place of keys."""
    try:
        then = blob(item["files"][0]["blob"]).read_text(encoding="utf-8", errors="replace") if item.get("files") else ""
        now = P.expand(item["path"]).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return then, keys.mask_text(now, {}, **_way(item, ""))


def unlisted(item: dict[str, Any], point: dict[str, Any]) -> dict[str, Any]:
    """Servers that are in a saved settings file but not among the things in the point. An earlier version could save a file that was newer than its list."""
    listed = {i["name"] for i in point["items"] if i["type"] == "mcp" and i.get("path") == item["path"]}
    try:
        return {name: entry for name, entry in _servers_in(item, blob(item["files"][0]["blob"]).read_text(encoding="utf-8", errors="surrogateescape")).items() if name not in listed and isinstance(entry, dict)} if table_of(item) and item.get("files") else {}
    except (ConfigError, OSError, KeyError, UnicodeError):
        return {}


def switches(item: dict[str, Any]) -> list[str]:
    """What the lists in this settings file are called that say which plugins are on. Each plugin has a tick of its own, so those stay as they are now."""
    return {"~/.claude/settings.json": ["enabledPlugins"], "~/.codex/config.toml": ["plugins"]}.get(item["path"], [])


def table_of(item: dict[str, Any]) -> str | None:
    """What the list of servers in this settings file is called, if it has one."""
    return next((f.key for a in APPS for f in (a.mcp, *a.extra.get("more_mcp", ())) if f and "~/" + f.path == item["path"]), None)


def _parsed(item: dict[str, Any], text: str) -> tuple[Any, Any]:
    """What is in a settings file, without its servers, and the servers. Those are items of their own, each with its own tick."""
    data, table = _read(item, text), table_of(item)
    return ({k: v for k, v in data.items() if k != table and k not in switches(item)}, data.get(table) if table else None) if isinstance(data, dict) else (data, None)


def _read(item: dict[str, Any], text: str) -> Any:
    return loads(keys.readable(text) or "{}", "toml" if item["path"].endswith(".toml") else "json")


def _only_servers(item: dict[str, Any]) -> bool:
    """Whether servers, and which plugins are on, are all that differs in a settings file."""
    own = [k for k in (table_of(item), *switches(item)) if k]
    if not own or not (texts := _both(item)):
        return False
    try:
        then, now = (_read(item, text) for text in texts)
        return isinstance(then, dict) and isinstance(now, dict) and _parsed(item, texts[0])[0] == _parsed(item, texts[1])[0] and any(then.get(k) != now.get(k) for k in own)
    except ConfigError:
        return False


def _named(node: Any, name: str, path: tuple[str, ...] = (), listed: bool = False) -> list[str]:
    """The parts of a settings file that belong to something protected: what is under its name, and each entry of a list that mentions it, as a whole."""
    word = lambda v: isinstance(v, str) and name in v.lower()  # noqa: E731
    if isinstance(node, dict):
        if listed and any(word(v) for v in node.values()):
            return [json.dumps([path, node], sort_keys=True, default=str)]
        return [part for k, v in node.items() for part in ([json.dumps([path, k, v], sort_keys=True, default=str)] if word(k) or word(v) else _named(v, name, (*path, k)))]
    if isinstance(node, list):
        return [part for v in node for part in ([json.dumps([path, v])] if word(v) else _named(v, name, path, True))]
    return []


def would_undo(path: Path, then: str | None) -> str | None:
    """Why a settings file that was changed since can't go back to `then` in an Undo: a rule protects it, or the part of something protected would change."""
    place = P.tilde(path)
    if place.removeprefix("~/") not in SETTINGS or not path.is_file():
        return None
    if reason := guard.lock_reason(policy_name=guard.policy(f"shell-config:{place}", path.name, "shell-config", place)):
        return reason
    if not guard.words():
        return None
    item = {"type": "settings", "name": path.name, "path": place}
    now = read_text(path) or ""
    word = _part_differs(item, [keys.mask_text(text, {}, **_way(item, "")) for text in (then or "", now)])
    return f"It has {word} settings that would change, and {guard.kept(word)}" if word else None


def _part_differs(item: dict[str, Any], texts: list[str]) -> str | None:
    """The protected name whose own part is not the same in both texts of a settings file."""
    for name in guard.words():
        try:
            if not item["path"].endswith((".json", ".jsonc", ".toml")):
                raise ConfigError("not a list of settings")
            one, two = (sorted(_named(_parsed(item, text)[0], name)) if text.strip() else [] for text in texts)
        except ConfigError:
            one, two = (sorted(line.strip() for line in text.splitlines() if name in line.lower()) for text in texts)
        if one != two:
            return guard.protected(name)
    return None


def protected(item: dict[str, Any], state: str) -> str | None:
    """Why a settings file can't go back: a rule protects it, or the part of something protected is different now. One that is gone may always come back."""
    if item["type"] != "settings" or not P.expand(item["path"]).is_file():
        return None
    if state == "changed" and (reason := guard.lock_reason(policy_name=guard.policy(f"shell-config:{item['path']}", item["name"], "shell-config", item["path"]))):
        return reason
    if not guard.words():
        return None
    if not (texts := _both(item)):
        return "Its saved copy is not there any more"
    word = _part_differs(item, list(texts))
    return f"It has {word} settings that differ now, and {guard.kept(word)}" if word else None
