"""Update everything that is low-risk in one go: what to leave out and why, and whether things still work afterwards."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import plistlib
import re
import signal
import subprocess
import time
from typing import Any, Callable

from . import scan_tools, system, updates
from .apps import which
from .paths import P, inside, read_text

if system.LINUX:
    from . import linuxapps as macapps
else:
    from . import macapps  # type: ignore[no-redef]

Log = Callable[[str], None]
_WRONG = re.compile(r"Library not loaded|bad interpreter|No such file or directory|Cannot find module|MODULE_NOT_FOUND|ModuleNotFoundError|ImportError|error while loading shared libraries|Traceback \(most recent", re.I)


def _numbers(version: str | None) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", (version or "").split("-")[0])]


def big_jump(have: str | None, latest: str | None) -> bool:
    """A new first number usually means that something works differently. Versions that are dates don't count."""
    a, b = _numbers(have), _numbers(latest)
    return bool(a and b and a[0] < 1900 and b[0] > a[0])


_units: tuple[float, str] = (0.0, "")


def _definitions() -> str:
    """The text of everything that starts programs by itself on this computer, read once a minute."""
    global _units
    if time.time() - _units[0] > 60 or not P.real_home:
        folders = (P.expand(".config/systemd/user"), Path("/etc/systemd/system"), Path("/etc/systemd/user"), Path("/usr/lib/systemd/system"), Path("/usr/lib/systemd/user")) if system.LINUX else (P.expand("Library/LaunchAgents"), Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons"))
        texts = []
        for folder in folders:
            for file in folder.glob("*") if folder.is_dir() else ():
                try:
                    data = file.read_bytes()[:200_000] if file.is_file() else b""
                    texts.append(json.dumps(plistlib.loads(data), default=str) if data.startswith(b"bplist") else data.decode("utf-8", errors="replace"))
                except (OSError, ValueError, plistlib.InvalidFileException):
                    continue
        _units = time.time(), "\n".join(texts)
    return _units[1]


def is_service(p: dict[str, Any]) -> bool:
    """Whether it runs in the background by itself, like a database. Also when somebody made the definition by hand."""
    name = str(p.get("name")).split("/")[-1]
    if p.get("manager") in ("apt", "snap") and system.LINUX:
        return macapps.has_service(p["manager"], p.get("ref") or name)  # type: ignore[attr-defined]
    if p.get("manager") != "brew":
        return False
    folders = (P.expand(".config/systemd/user"), Path("/etc/systemd/system"), Path("/usr/lib/systemd/system")) if system.LINUX else (P.expand("Library/LaunchAgents"), Path("/Library/LaunchDaemons"))
    names = (f"homebrew.{name}.service", f"sh.brew.{name}.service") if system.LINUX else (f"homebrew.mxcl.{name}.plist", f"sh.brew.{name}.plist")          # Homebrew changed how it calls them in 2026
    if any((folder / n).exists() for folder in folders for n in names):
        return True
    places = [rf"/(?:opt|Cellar)/{re.escape(name)}/", *(rf"{re.escape(system.BREW)}/s?bin/{re.escape(b)}(?![\w.-])" for b in p.get("bins") or ())]
    return bool(re.search("|".join(places), _definitions()))


def why_not(p: dict[str, Any], hit: dict[str, Any]) -> str | None:
    """Why this update is left out, or None when it is low-risk."""
    if reason := rule(p, hit):
        return reason
    if macapps.running(p) if p["kind"] == "macapp" else p.get("policy") == "SKIP_IF_RUNNING" and updates.running(p):
        return "It is open right now"
    return None


def rule(p: dict[str, Any], hit: dict[str, Any]) -> str | None:
    """The same, apart from whether it is open right now, which takes a moment to find out."""
    if reason := updates.blocked(p) if p.get("manager") else p["lock"]:
        return reason
    if hit.get("edited"):
        return "You changed your copy, and updating would replace it"
    if hit.get("unsure"):
        return "It is not on record how this copy was when it was installed, so you may have changed it"
    if p["kind"] == "plugin":
        return "Plugins can add things that run by themselves, so look at this one yourself"
    if p.get("rule"):
        return f"It was installed with the version rule {p['rule']}"
    if p.get("policy", "SAFE_AUTO") not in ("SAFE_AUTO", "SKIP_IF_RUNNING"):
        return "No rule says yet that it is safe to update by itself" if p["policy"] == "UNCLASSIFIED" else f"{system.RULES[0].upper() + system.RULES[1:]} leave this one to you"
    if is_service(p):
        return "It runs in the background as a service, and its data can depend on the version"
    if big_jump(p.get("version"), hit.get("latest")):
        return f"It is a big step, from {p['version']} to {hit['latest']}, which can change how it works"
    return None


# ------------------------------------------------------------------ does it still work?
RANK = {"fails": 0, "hangs": 1, "odd": 2, "ok": 3}


def probe(command: str) -> tuple[str, str]:
    """Ask a command for its version. ("ok", "") when it answers; "odd" when it runs but does not know the question; "hangs" when it had to be stopped; "fails" when it can't start. Second: what went wrong."""
    name, program = os.path.basename(command), which(command)
    if not program:
        return "fails", f"{name} is not there any more"
    try:
        process = subprocess.Popen([program, "--version"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", env=scan_tools.env(), cwd=str(P.home), start_new_session=True)
    except OSError as error:
        return "fails", f"{name} can’t be started: {error.strerror}"
    try:
        said, _ = process.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        return "hangs", f"{name} does not answer"
    if process.returncode in (126, 127) or process.returncode < 0 or (process.returncode and _WRONG.search(said)):
        line = next((x.strip() for x in said.splitlines() if _WRONG.search(x)), "")
        return "fails", f"{name} does not start" + (f": {line[:160]}" if line else "")
    return ("odd", f"{name} reports a problem (code {process.returncode})") if process.returncode else ("ok", "")


def starts(command: str) -> str | None:
    """What is wrong when a command can't start, or None. One that only does not know the question counts as fine here."""
    state, note = probe(command)
    return note if state == "fails" else None


def main_command(p: dict[str, Any]) -> str | None:
    bins = p.get("bins") or []
    return p["name"] if p["name"] in bins else bins[0] if bins else None


def own_command(p: dict[str, Any]) -> str | None:
    """The full path of the command that belongs to exactly this installation. Another one with the same name can come first in a Terminal."""
    name = main_command(p)
    if not name:
        return None
    if p["manager"] == "cli":
        return p["path"]
    path, mine = scan_tools.env()["PATH"].split(":"), os.path.realpath(p["path"])
    places = {"brew": [f"{system.BREW}/bin", f"{system.BREW}/sbin", "/usr/local/bin", "/usr/local/sbin"], "bun": [str(P.expand(".bun/bin"))], "uv": [str(P.expand(".local/bin"))], "pipx": [str(P.expand(".local/bin"))], "cargo": [str(P.expand(".cargo/bin"))], "dotnet": [str(P.expand(".dotnet/tools"))]}.get(p["manager"], [])
    if p["manager"] == "npm":
        places = [str(Path(p["path"].split("/lib/node_modules/")[0]) / "bin")]
    found = [f for folder in dict.fromkeys([*places, *path]) if os.path.exists(f := os.path.join(folder, name))]
    if p["manager"] in ("cargo", "dotnet"):
        return next((f for f in found if os.path.dirname(f) in places), None)
    if p["manager"] == "brew":
        return next((f for f in found if f"/Cellar/{p['name'].split('/')[-1]}/" in os.path.realpath(f)), None)
    if p["manager"] == "apt":                                # its files are spread over the system, and only dpkg knows which are its own
        try:
            own = {os.path.realpath(f) for f in macapps._apt()[0].files(str(p.get("ref") or p["name"])) if os.path.basename(f) == name}
        except (AttributeError, RuntimeError):
            return None
        return next((f for f in found if os.path.realpath(f) in own), None)
    if hit := next((f for f in found if inside(os.path.realpath(f), mine)), None):
        return hit
    if p["manager"] == "pnpm":                                # it puts a small script in between, which names the package
        return next((f for f in found if any(inside(os.path.realpath(os.path.join(os.path.dirname(f), w)), mine) for w in re.findall(r'"\$basedir/([^"]+)"', read_text(f, 20_000) or ""))), None)          # the one of another pnpm folder can come first
    return found[0] if p["manager"] == "cask" and len({os.path.realpath(f) for f in found}) == 1 else None          # an app in between, so it is only certain when there is one


def servers(active: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The servers worth testing: each different one that is set up for the whole computer. One that works on an open project can't be tested without it."""
    seen, out = set(), []
    for p in active:
        if p["kind"] == "mcp" and p["scope"] == "user" and p.get("keys") and p["enabled"] and not p.get("unsure") and p["status"] != "broken" and not p["bundle"] and not str((p.get("mcp") or {}).get("command") or "").startswith("./") and not re.search(r"\$\{(workspaceFolder|CLAUDE_PROJECT_DIR)\}", p.get("runs") or ""):
            same = p.get("exact") or (p["runs"], json.dumps(p["mcp"], sort_keys=True))
            if same not in seen:
                seen.add(same)
                out.append(p)
    return out


def check(op: dict[str, Any], run: Callable[[dict[str, Any]], Any], log: Log) -> list[str]:
    """Runs twice, before and after the updates, and compares. `run` carries out one command."""
    bag, after = op["bag"], op["when"] == "after"

    def test(server: dict[str, Any]) -> tuple[str, str]:
        try:
            result = op["test"](server["id"])
            return result["state"], result.get("note") or ""
        except Exception as error:  # noqa: BLE001 - a server that can't be tested says nothing about the updates
            return "unknown", str(error)
    if not after:
        with ThreadPoolExecutor(4) as pool:
            bag["tools"] = {t["id"]: state for t, (state, _) in zip(op["tools"], pool.map(lambda t: probe(t["command"]), op["tools"]))}
        with ThreadPoolExecutor(4) as pool:
            bag["servers"] = {s["id"]: state for s, (state, _) in zip(op["servers"], pool.map(test, op["servers"]))}
        good = sum(1 for s in bag["servers"].values() if s == "ok")
        log(f"Works now: {sum(s == 'ok' for s in bag['tools'].values())} of {len(bag['tools'])} commands, {good} of {len(bag['servers'])} servers")
        return []
    wrong, fine, unsure = [], 0, []
    for tool in op["tools"]:
        was = RANK[bag["tools"].get(tool["id"], "fails")]
        if not was:                                          # it did not start before either
            continue
        state, said = probe(tool["command"])
        if RANK[state] < was and state != "fails":
            state, said = probe(tool["command"])             # once more, because the first start after an update can be slow
        if RANK[state] >= was:
            fine += state == "ok"
            if state != "ok":
                unsure.append(tool["name"])
        elif tool["id"] in bag.get("refused", ()):           # what is there now may be somebody's own copy
            wrong.append(f"{tool['name']} answers less well than before ({said}). It was not updated, so nothing was put back")
        elif tool["id"] in bag.get("failed", ()) and tool.get("place") and scan_tools.version_now(tool["place"]) == tool["version"]:          # its update never got anywhere, so there is nothing to go back from
            wrong.append(f"{tool['name']} answers less well than before ({said}), but it was not updated: it is still at {tool['version']}")
        elif tool["back"]:
            log(f"{said}. Going back to {tool['name']} {tool['version']}")
            try:
                run({"op": "run", "argv": tool["back"]})
            except Exception as error:  # noqa: BLE001
                wrong.append(f"{tool['name']} did not work after its update, and going back to {tool['version']} failed: {error}")
                continue
            now, version = probe(tool["command"])[0], scan_tools.version_now(tool["place"]) if tool.get("place") else None
            wrong.append(f"{tool['name']} did not work after its update, so it " + ("was put back, but still does not work" if RANK[now] < was else f"went back to {tool['version']}" if version == tool["version"] else f"was put back and starts again, but it is at version {version or 'nobody knows'}, not {tool['version']}"))
        else:
            wrong.append(f"{tool['name']} does not work after its update ({said}). Open it and press Fix it")
    before = [s for s in op["servers"] if bag["servers"].get(s["id"]) == "ok"]
    with ThreadPoolExecutor(4) as pool:
        for server, (state, note) in zip(before, pool.map(test, before)):
            if state == "failed":
                state, note = test(server)               # once more, because the first start after an update can be slow
            if state == "failed":
                wrong.append(f"The server {server['name']} worked before and does not now: {note}")
            elif state == "ok":
                fine += 1
            else:
                wrong.append(f"The server {server['name']} worked before, and now " + ("wants a sign-in" if state == "sign-in" else f"could not be checked: {note}"))
    if unsure:
        log(f"These run, but do not say whether they are well: {', '.join(unsure[:8])}")
    log(f"Checked again: {fine} still work" + (f", {len(wrong)} do not" if wrong else ""))
    return wrong
