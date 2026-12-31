"""When each skill, MCP server, agent and plugin was last used, from the records Claude Code and Codex keep on this Mac.

Only names, counts and dates are taken from the session files. Other apps keep no record that can be read here.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Iterator

from .configio import ConfigError, load
from .paths import P, inside, private_dir, write_private

FORMAT = 1
_TIME = re.compile(rb'"timestamp":"(\d{4}-\d\d-\d\dT[\d:.]+Z?)"')
# A quote inside a message is escaped (\"), so these only match real tool calls, not text that talks about them.
_CLAUDE = re.compile(rb'"type":"tool_use"[^{}]{0,300}?"name":"(?:(mcp__[^"\\]+)|Skill"[^{}]{0,80}?"input":\{[^{}]{0,400}?"skill":"([^"\\]+)|(?:Agent|Task)"[^{}]{0,80}?"input":\{.{0,20000}?"subagent_type":"([^"\\]+))"')
_CODEX_MCP = re.compile(rb'"type":"McpToolCall"[^{}]{0,300}?"server":"([^"\\]+)"')
_CODEX_SKILL = re.compile(rb"skills/(?:[\w.-]+/)?([\w.-]+)/SKILL\.md")


def _claude_line(line: bytes) -> Iterator[tuple[str, str]]:
    if b'"tool_use"' in line:
        for server, skill, agent in _CLAUDE.findall(line):
            if server:
                yield "mcp", server.decode().split("__")[1]
            elif skill:
                yield "skill", skill.decode().lstrip("/")
            elif agent:
                yield "agent", agent.decode()


def _codex_line(line: bytes) -> Iterator[tuple[str, str]]:
    if b'"item_completed"' not in line[:400]:
        return
    for server in _CODEX_MCP.findall(line[:4000]):
        yield "mcp", server.decode()
    if b'"CommandExecution"' in line[:600]:
        head = line[:6000]                         # the command comes first; its output can quote anything
        head = head[:head.find(b'"aggregated_output"')] if b'"aggregated_output"' in head else head
        for skill in set(_CODEX_SKILL.findall(head)):
            yield "skill", skill.decode()


def collect() -> dict[str, Any]:
    """{"seen": {"skill:name": {"count", "last", "apps"}}, "since": first record}. Files already read are not read again."""
    file = private_dir(P.state) / "usage.json"
    try:
        cache = json.loads(file.read_text(encoding="utf-8"))
        cache = cache["files"] if cache.get("format") == FORMAT else {}
    except (OSError, ValueError, KeyError):
        cache = {}
    files: dict[str, Any] = {}
    for root, app, reader in ((".claude/projects", "claude-code", _claude_line), (".codex/sessions", "codex", _codex_line), (".codex/archived_sessions", "codex", _codex_line)):
        closed: list[str] = []                               # what can't be opened now was read before, and that still counts
        for folder, _, names in os.walk(P.expand(root), onerror=lambda error: closed.append(str(error.filename))):
            for name in names:
                if not name.endswith(".jsonl"):
                    continue
                path = os.path.join(folder, name)
                try:
                    info = os.stat(path)
                    old = cache.get(path)
                    if old and old["size"] == info.st_size:
                        files[path] = old
                        continue
                    files[path] = {"size": info.st_size, "app": app, **_read(path, reader)}
                except FileNotFoundError:
                    continue
                except OSError:
                    if path in cache:
                        files[path] = cache[path]
        files |= {path: old for path, old in cache.items() if path not in files and any(inside(path, folder) and os.path.lexists(folder) for folder in closed)}
    write_private(file, json.dumps({"format": FORMAT, "files": files}))
    return _total(files)


def _read(path: str, reader: Any) -> dict[str, Any]:
    hits: dict[str, list[Any]] = {}
    first = last = ""
    with open(path, "rb") as handle:
        for line in handle:
            stamp = _TIME.search(line)
            if stamp:
                last = stamp.group(1).decode()
                first = first or last
            for kind, name in reader(line):
                entry = hits.setdefault(f"{kind}:{name.lower()}", [0, ""])
                entry[0] += 1
                entry[1] = max(entry[1], last)
    return {"hits": hits, "first": first}


def _total(files: dict[str, Any]) -> dict[str, Any]:
    seen: dict[str, dict[str, Any]] = {}

    def add(key: str, count: int, last: str, app: str) -> None:
        entry = seen.setdefault(key, {"count": 0, "last": "", "apps": []})
        entry["count"] += count
        entry["last"] = max(entry["last"], last)
        if app not in entry["apps"]:
            entry["apps"].append(app)

    for record in files.values():
        for key, (count, last) in record["hits"].items():
            add(key, count, last[:10], record["app"])
    # Claude Code keeps its own longer-lived tally of skills and plugins; prefer it where it counts more.
    from .scan_ai import iso
    try:
        own = load(P.expand(".claude.json"))
    except ConfigError:
        own = {}
    for field, kind in (("skillUsage", "skill"), ("pluginUsage", "plugin")):
        for name, record in (own.get(field) or {}).items() if isinstance(own, dict) else ():
            count, stamp = int(record.get("usageCount") or 0), record.get("lastUsedAt")
            if count and stamp:
                key = f"{kind}:{name.lower()}"
                before = seen.get(key, {"count": 0, "last": "", "apps": []})
                seen[key] = {"count": max(before["count"], count), "last": max(before["last"], iso(stamp / 1000) or ""), "apps": sorted({*before["apps"], "claude-code"})}
    for key in list(seen):                                   # Codex writes a server's name as it is, and Claude Code with other signs replaced
        kind, _, name = key.partition(":")
        if kind == "mcp" and (tidy := f"mcp:{re.sub(r'[^a-z0-9_-]', '_', name)}") != key:
            one, two = seen.pop(key), seen.get(tidy, {"count": 0, "last": "", "apps": []})
            seen[tidy] = {"count": one["count"] + two["count"], "last": max(one["last"], two["last"]), "apps": sorted({*one["apps"], *two["apps"]})}
    return {"seen": seen, "since": min((r["first"][:10] for r in files.values() if r["first"]), default=None)}


def lookup(seen: dict[str, Any], kind: str, name: str, bundle: str | None = None, plugin: str | None = None) -> dict[str, Any] | None:
    """The record for one item, allowing for the ways apps name things that come from a plugin."""
    name = name.lower()
    if kind in ("mcp", "connector"):                 # tool names only allow letters, digits, dashes and underscores
        name = re.sub(r"[^a-z0-9_-]", "_", name)
    if kind == "connector":
        kind, name = "mcp", f"claude_ai_{name}"
    names = [f"{kind}:{name}"]
    if bundle:
        plug = bundle.lower().removesuffix(" plugin").replace(" ", "-")
        names = [f"{kind}:{plug}:{name}", f"{kind}:plugin_{plug}_{name}"] + (["skill:anthropic-skills:" + name, f"skill:{name}"] if bundle == "Claude account" else [])
    if kind == "plugin" and plugin:
        names = [f"plugin:{plugin.lower()}"]
    found = [seen[n] for n in names if n in seen]
    if not found:
        return None
    return {"count": sum(f["count"] for f in found), "last": max(f["last"] for f in found), "apps": sorted({a for f in found for a in f["apps"]})}
