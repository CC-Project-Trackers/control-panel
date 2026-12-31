"""What appeared, disappeared or changed between two scans, and whether this panel or something else did it."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import re
from typing import Any

from .apps import APPS
from .paths import P, Shared, private_dir, write_private
from .redact import VAULT

KEEP = 1000
PROGRAMS = {a.id: {os.path.basename(x).lower() for x in ({"claude-code": "claude", "antigravity": "agy"}.get(a.id, a.id), a.plugin_cli, *a.extension_cli) if x} for a in APPS}          # the commands that change each app's plugins and extensions


def touches(plan_ops: list[dict[str, Any]]) -> dict[str, Any]:
    """The files, entries and names a plan works on, to tell the panel's own changes from other people's."""
    paths, entries, words = set(), set(), set()              # words are (program, word): an update of npm's `x` is none of Homebrew's `x`
    for op in plan_ops:
        if op["op"] in ("config", "claude_mcp"):
            where = op["keys"][1] if op["keys"][:1] == ["projects"] and len(op["keys"]) > 1 else None          # Claude Code keeps the servers of every project in one file
            entries.update((op["file"], where, name) for name in [op["name"], *op["keys"]])
            words.update(("settings", key.lower()) for key in [*op["keys"], op["name"]])
        elif op["op"] in ("run", "keep_npm", "apt"):
            programs = {os.path.basename(w).lower() for w in op["argv"][:2]}          # the second one when a password is asked for first
            for word in op["argv"][1:]:
                words.update((program, w) for program in programs for w in (word.lower(), re.sub(r"(?<=.)(@[^@/]*|==.*)$", "", word).lower()))
            words.update((program, program) for program in programs if op["argv"][0].startswith("/"))          # a tool that updates itself
        elif op["op"] == "settings" and (op.get("key") or op.get("keep")):          # the servers and plugins in it that did not change are nobody's change
            entries.update((op["path"], None, name) for name in op.get("set") or ())
            paths.add(f"{op['path']}#whole")
        elif op.get("path"):
            paths.add(op["path"])
            entries.update((op["path"], None, name) for name in op.get("set") or ())
    return {"paths": paths, "entries": entries, "words": words}


def _mine(p: dict[str, Any], did: dict[str, Any]) -> bool:
    names = {str(p.get(k) or "").lower() for k in ("name", "ref", "plugin", "extension")} - {""}
    real = os.path.join(os.path.realpath(os.path.dirname(p["path"])), os.path.basename(p["path"]))
    if p.get("manager"):
        programs = {"cask": {"brew"}, "apt": {"apt", "apt-get"}, "mas": {"mas"}}.get(p["manager"], {p["manager"]}) | ({n for n in (*map(os.path.basename, p.get("places") or ()), os.path.basename(p["path"]))} if p["manager"] == "cli" else set())
    elif p["kind"] in ("plugin", "extension"):
        programs = {"settings", *PROGRAMS.get(p["apps"][0]["id"] if p["apps"] else "", ())}
    else:
        programs = set()
    return bool({p["path"], real} & did["paths"] or any((p["path"], where, p["name"]) in did["entries"] for where in {None, p.get("project")}) or {(a, n) for a in programs for n in names} & did["words"])


def between(before: list[dict[str, Any]], after: list[dict[str, Any]], acts: list[tuple[dict[str, Any], str]] = (), since: float = 0) -> list[dict[str, Any]]:  # type: ignore[assignment]
    """`acts` are the changes made with this panel since the scan before, at `since`: (what it touched, its title), newest first."""
    old = {p["id"]: p for p in before if not p["bundle"]}          # parts of a plugin are covered by the plugin itself
    new = {p["id"]: p for p in after if not p["bundle"]}
    gone, come, out = [p for i, p in old.items() if i not in new], [p for i, p in new.items() if i not in old], []

    def add(what: str, p: dict[str, Any], detail: str = "") -> None:
        out.append({"what": what, "kind": p["kind"], "name": p["name"], "path": P.tilde(p["path"]), "project": P.tilde(p["project"]) if p.get("project") else None,
                    "apps": [a["id"] for a in p["apps"] if a["how"] == "own"], "detail": detail, "by": next((title for did, title in acts if _mine(p, did)), None), "place": p["id"]})

    where = lambda p: (p["kind"], p["name"], p.get("project"), p["apps"][0]["id"] if p["apps"] else "", p.get("manager"))  # noqa: E731
    for p in list(come):
        twin = next((g for g in gone if where(g) == where(p)), None)
        if twin:                                                    # same thing, stored in a new folder (plugins do this on every update)
            gone.remove(twin)
            come.remove(p)
            detail = _difference(twin, p)
            if detail or os.path.dirname(twin["path"]) != os.path.dirname(p["path"]):
                add("changed", p, detail or f"Moved from {P.tilde(twin['path'])}")
    for p in come:
        if not (p.get("born") and p["born"] < since) or any(_mine(p, did) for did, _ in acts):              # a command that was there already, and that the panel only now finds
            add("added", p)
    for p in gone:
        if not (p.get("manager") == "cli" and os.path.lexists(p["path"])):      # it is listed with the tool it belongs to now
            add("removed", p)
    for i, p in new.items():
        detail = _difference(old[i], p) if i in old else ""
        if detail:
            add("changed", p, detail)
    return out


def _difference(a: dict[str, Any], b: dict[str, Any]) -> str:
    if a.get("version") and b.get("version") and a["version"] != b["version"]:
        return f"{a['version']} → {b['version']}"
    if a["enabled"] != b["enabled"]:
        return "Switched on" if b["enabled"] else "Switched off"
    if b["status"] == "broken" != a["status"]:
        return "Stopped working"
    if a["status"] == "broken" != b["status"]:
        return "Works again"
    if a.get("hash") and b.get("hash") and (a.get("plain") or a["hash"]) != (b.get("plain") or b["hash"]) and not b.get("link"):      # a link only shows what changed in the original
        return "Its content changed"
    if a.get("exact") and b.get("exact") and a["exact"] != b["exact"]:
        return "Its settings changed" if (a.get("runs"), a.get("mcp")) != (b.get("runs"), b.get("mcp")) else "A key or another setting of it changed"
    if b["kind"] in ("mcp", "hook") and (a.get("runs"), a.get("mcp")) != (b.get("runs"), b.get("mcp")):
        return "Its settings changed"
    return ""


class History:
    _busy = Shared("changes", loose=True)

    def __init__(self) -> None:
        self.rows = self._read()

    def _read(self) -> list[dict[str, Any]]:
        try:
            rows = json.loads(self._file.read_text(encoding="utf-8"))
            for row in rows if isinstance(rows, list) else ():
                if row.get("kind") == "hook" and re.match(r"\w+=", str(row.get("name"))):          # an earlier version took what was set in front of a command for its name
                    row["name"] = row["name"].partition("=")[0]
            return rows if isinstance(rows, list) else []
        except (OSError, ValueError):
            return []

    @property
    def _file(self):
        return P.state / "changes.json"

    def add(self, found: list[dict[str, Any]], since: float) -> None:
        if not found:
            return
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        private_dir(P.state)
        with self._busy:                                  # another open panel may have added something since
            self.rows = ([{"time": now, "since": since, **VAULT.scrub_data(row)} for row in found] + (self._read() or self.rows))[:KEEP]
            write_private(self._file, json.dumps(self.rows))
