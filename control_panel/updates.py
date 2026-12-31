"""Find newer versions of tools, skills and plugins. Looking only reads; the updates themselves go through a confirmed plan."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import time
from typing import Any, Callable
from urllib.parse import quote
from urllib.request import Request, urlopen

from . import clitools, guard, scan_tools, system
from .apps import which
from .configio import ConfigError, load
from .paths import P, private_dir
from .redact import MASK

if system.LINUX:
    from . import linuxapps as macapps
else:
    from . import macapps  # type: ignore[no-redef]

Log = Callable[[str], None]
GIT_SAFE = ["-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always"]


def git_env() -> dict[str, str]:
    return {**scan_tools.env(), "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/usr/bin/false", "GIT_LFS_SKIP_SMUDGE": "1"}


def git(*args: str, timeout: int = 120) -> str | None:
    if not which("git"):
        return None
    try:
        done = subprocess.run(["git", *GIT_SAFE, *args], capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, env=git_env())
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def tree_hash(folder: str | Path) -> str:
    """The id git gives this folder, so a local copy can be compared with a repository without downloading files."""
    def blob(data: bytes) -> str:
        return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()

    rows = []
    for entry in os.scandir(folder):
        if entry.name in (".DS_Store", ".git"):
            continue
        name = entry.name.encode()
        if entry.is_symlink():
            rows.append((name, b"120000", blob(os.readlink(entry.path).encode())))
        elif entry.is_dir():
            rows.append((name + b"/", b"40000", tree_hash(entry.path)))
        else:
            rows.append((name, b"100755" if entry.stat().st_mode & 0o100 else b"100644", blob(Path(entry.path).read_bytes())))
    body = b"".join(mode + b" " + name.rstrip(b"/") + b"\0" + bytes.fromhex(digest) for name, mode, digest in sorted(rows))
    return hashlib.sha1(b"tree %d\0" % len(body) + body).hexdigest()


def same_file(one: Path, other: Path) -> bool | None:
    try:
        with open(one, "rb") as a, open(other, "rb") as b:
            return hashlib.file_digest(a, "sha256").digest() == hashlib.file_digest(b, "sha256").digest()
    except OSError:
        return None


def version_key(text: str, manager: str | None = None) -> tuple[Any, ...]:
    """Orders versions; a pre-release sorts before its release. What stands behind a dash is one for npm, Cargo and .NET, whatever it says."""
    main, _, _ = str(text).strip().lstrip("vV").partition("+")
    match = re.match(r"\d+(?:[._]\d+)*", main)
    numbers = [int(n) for n in re.split(r"[._]", match.group(0))] if match else []
    while numbers and numbers[-1] == 0:
        numbers.pop()
    rest = main[match.end():] if match else main
    if manager in SEMVER and rest.startswith("-"):          # there alpha.1 and alpha1 are two versions
        return numbers, 0, tuple((0, int(w), "") if w.isdigit() else (1, 0, w) for w in rest[1:].split("."))
    early = bool(re.match(r"[-._]?(a|b|c|rc|alpha|beta|dev|pre|next|canary|nightly|preview|insiders|experimental)", rest, re.I))
    words = tuple((0, int(w), "") if w.isdigit() else (1, 0, _STAGE.get(w.lower(), w.lower()) if early else w.lower()) for w in re.findall(r"\d+|[A-Za-z]+", rest))          # post10 comes after post9
    return numbers, 0 if early else 1, words


SEMVER = ("npm", "pnpm", "bun", "cargo", "dotnet")
_STAGE = {"dev": "0", "a": "1", "alpha": "1", "b": "2", "beta": "2", "c": "3", "rc": "3", "pre": "3", "preview": "3"}          # the order in which Python versions come out


def newer(latest: str | None, have: str | None, manager: str | None = None) -> bool:
    return bool(latest and have) and version_key(str(latest), manager) > version_key(str(have), manager)


def fetch_json(url: str) -> Any:
    with urlopen(Request(url, headers={"User-Agent": "mac-control-panel"}), timeout=20) as reply:
        return json.load(reply)


def latest_version(manager: str, name: str) -> str | None:
    bare = re.sub(r"\[.*\]$", "", name)
    if manager in ("npm", "pnpm", "bun"):
        return fetch_json(f"https://registry.npmjs.org/{quote(bare, safe='@')}/latest").get("version")
    if manager in ("uv", "pipx"):
        return fetch_json(f"https://pypi.org/pypi/{quote(bare)}/json")["info"].get("version")
    if manager == "cargo":
        return fetch_json(f"https://crates.io/api/v1/crates/{quote(bare)}")["crate"].get("max_stable_version")
    if manager == "dotnet":
        stable = [v for v in fetch_json(f"https://api.nuget.org/v3-flatcontainer/{quote(bare.lower())}/index.json")["versions"] if "-" not in v]
        return stable[-1] if stable else None
    return None


# ---------------------------------------------------------------- looking
class Partly(RuntimeError):
    """Some of a source could not be read. `found` is what the rest of it says."""

    def __init__(self, text: str, found: dict[str, dict[str, Any]]) -> None:
        super().__init__(text)
        self.found = found


def check(tools: list[dict[str, Any]], placements: list[dict[str, Any]], log: Log, managers: dict[str, Any] | None = None, earlier: dict[str, dict[str, Any]] | None = None) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """{placement id: what is newer}. Anything that could not be checked is named in the second value, and keeps what the check before found (`earlier`)."""
    found: dict[str, dict[str, Any]] = {}
    missed: list[str] = []
    jobs: list[tuple[str, Callable[[], dict[str, dict[str, Any]]]]] = [("Homebrew", _homebrew), ("Claude Code plugins", lambda: _claude_plugins(placements))]
    for tool in tools:
        if tool["manager"] in ("npm", "pnpm", "bun", "uv", "pipx", "cargo", "dotnet") and not tool.get("from_git") and (not tool["lock"] or tool.get("updatable") and not blocked(tool)):
            jobs.append((tool["name"], lambda tool=tool: _package(tool)))  # type: ignore[misc]
    for tool in tools:
        if tool["manager"] == "cli" and tool.get("updatable") and not tool["lock"] and clitools.KNOWN[tool["ref"]].newest:
            jobs.append((tool.get("title") or tool["name"], lambda tool=tool: _own(tool)))  # type: ignore[misc]
    jobs += [(app["name"], lambda app=app: _own_updater(app)) for app in tools if app["kind"] == "macapp" and app.get("feed")]  # type: ignore[misc]
    if system.LINUX:
        jobs += [("Snap", lambda: macapps.snap_updates(tools)), ("Flatpak", lambda: macapps.flatpak_updates(tools))]  # type: ignore[attr-defined]
    for row, key in _side_packages(managers or {}):
        jobs.append((row["name"], lambda row=row, key=key: _side(row, key)))  # type: ignore[misc]
    for (url, branch), group in _skill_sources(placements).items():
        jobs.append((f"skills from {url.removeprefix('https://github.com/').removesuffix('.git')}{f' ({branch})' if branch else ''}", lambda url=url, branch=branch, group=group: _skills(url, group, branch)))  # type: ignore[misc]
    log(f"Checking {len(jobs)} sources")
    with ThreadPoolExecutor(8) as pool:
        for (name, _), future in [(job, pool.submit(job[1])) for job in jobs]:
            try:
                hits = future.result()
                found |= {place: {**hit, "source": name} for place, hit in hits.items()}
                for hit in hits.values():
                    log(f"{hit['name']}: {hit.get('have') or 'your copy'} → {hit['latest']}")
            except Partly as error:
                missed.append(name)
                found |= {place: {**hit, "source": name} for place, hit in error.found.items()}
                log(f"Could not check all of {name}: {error}")
            except Exception as error:  # noqa: BLE001 - one unreachable source must not hide the others
                missed.append(name)
                log(f"Could not check {name} ({type(error).__name__})")
    found = {place: hit for place, hit in (earlier or {}).items() if hit.get("source", hit.get("name")) in missed} | found
    _tidy({hit["repo"] for hit in found.values() if hit.get("repo")})
    return found, missed


def _tidy(keep: set[str]) -> None:
    """Drop old downloads. Recent ones stay, because a plan that is open right now may still copy from them."""
    for folder in (P.state / "updates").glob("*") if (P.state / "updates").is_dir() else ():
        if str(folder) not in keep and time.time() - folder.stat().st_mtime > 1800:
            shutil.rmtree(folder, ignore_errors=True)


def blocked(p: dict[str, Any]) -> str | None:
    """Why the panel won't install this update by itself, or None."""
    if p["lock"] and not (p.get("updatable") and str(p["lock"]).startswith("npm removes itself") and p.get("policy") not in guard.LOCKED):          # npm can be updated, only not removed
        return p["lock"]
    if p.get("inventory") and (only := guard.look_only(p["inventory"])):
        return only
    if p.get("policy") == "PAID_PORTAL" and p["manager"] in scan_tools.LABEL:
        return "It is paid software. Update it in the app itself or on its maker’s site"
    if p.get("held"):
        return p["held"]
    if p.get("from_git") and p["manager"] in ("npm", "pnpm", "bun", "cargo", "dotnet"):          # also when an update for the public one was found before
        return "It comes from a folder or address of your own, and an update would put the public package with the same name in its place"
    if unknown_address(p) and p.get("rule"):
        return "Something was added to it from an address with a key in it, which the panel does not keep. Update it in Terminal"
    if p["manager"] in ("own", "appimage"):
        return "Nothing updates it for you. Get the new version where you got this one"
    if p["kind"] == "macapp" and p["manager"] != "cask" and not system.LINUX:
        return "Update it in the App Store" if p["manager"] == "mas" else "It updates itself. Open it, then choose Check for Updates in its menu"
    if p.get("policy") == "NEEDS_USER_SUDO":
        return f"It needs your {system.COMPUTER} password. Run this in Terminal: " + " ".join(command(p))
    return None


def by_hand(p: dict[str, Any]) -> bool:
    """Whether an update is there for the person to do somewhere else, so not one that a rule or a pin keeps away."""
    return bool(p.get("manager") and not p["lock"] and not p.get("held") and not guard.look_only(p.get("inventory") or "") and blocked(p))


def command(p: dict[str, Any], version: str | None = None) -> list[str]:
    """`version` is the one that was shown, for the managers that can install exactly that one."""
    name = p.get("ref") or p["name"]
    bare, exact = re.sub(r"\[.*\]$", "", name), version if version and re.fullmatch(r"[A-Za-z0-9][\w.+-]*", version) else None
    cask = ["brew", "upgrade", "--cask", name]
    if p["manager"] == "cask" and guard.method("cask", name) == f"brew reinstall --cask {name}":          # for a few apps "upgrade" says it is done and does nothing
        cask = ["brew", "reinstall", "--cask", name]
    return {"brew": ["brew", "upgrade", "--formula", name], "cask": cask, "npm": ["npm", "install", "-g", f"{name}@{exact or 'latest'}"],
            "pnpm": ["pnpm", "add", "-g", f"{name}@{exact or 'latest'}"], "bun": ["bun", "add", "-g", f"{name}@{exact or 'latest'}"],
            # "upgrade" keeps to a version rule such as ==1.0, which an earlier undo may have left; installing again drops the rule.
            "uv": ["uv", "tool", "install", "--upgrade", name, *added(p)] if p.get("rule") else ["uv", "tool", "upgrade", bare],
            "pipx": ["pipx", "upgrade", bare], "cargo": ["cargo", "install", "--locked", name, *(["--version", exact] if exact else [])], "dotnet": ["dotnet", "tool", "update", "-g", name, *(["--version", exact] if exact else [])], "cli": clitools.update_command(p) if p["manager"] == "cli" else [],
            "apt": ["sudo", "apt", "install", "--only-upgrade", name], "snap": ["pkexec", "/usr/bin/snap", "refresh", name], "flatpak": ["flatpak", "update", "-y", "--noninteractive", "--user" if p.get("user") else "--system", name]}[p["manager"]]


def unknown_address(p: dict[str, Any]) -> bool:
    """Whether something was added to it from an address with a key in it. The panel does not keep such keys, so it could not bring it back."""
    return any(MASK in str(extra) for extra in p.get("with") or ())


def added(p: dict[str, Any]) -> list[str]:
    """What somebody added to a tool of uv, which leaves it out when the tool is installed again without these words."""
    return [word for extra in p.get("with") or () for word in ("--with", extra)]


def previous(p: dict[str, Any]) -> list[str] | None:
    """The command that goes back to the version installed now. Homebrew only offers its current version."""
    name, old = p.get("ref") or p["name"], p.get("version")
    if not old or unknown_address(p):
        return None
    return {"npm": ["npm", "install", "-g", f"{name}@{old}"], "pnpm": ["pnpm", "add", "-g", f"{name}@{old}"], "bun": ["bun", "add", "-g", f"{name}@{old}"],
            "uv": ["uv", "tool", "install", f"{name}=={old}", *added(p)], "pipx": ["pipx", "install", "--force", f"{name}=={old}"],
            "cargo": ["cargo", "install", "--locked", name, "--version", old], "cli": clitools.back_command(p) if p["manager"] == "cli" else None, "dotnet": ["dotnet", "tool", "update", "-g", name, "--version", old, "--allow-downgrade"]}.get(p["manager"])


def running(p: dict[str, Any]) -> bool:
    """Whether something with this tool's name is running (the inventory's SKIP_IF_RUNNING rule)."""
    if p["manager"] == "cli":                            # its own files say it exactly: other programs can have the same word in their name
        return clitools.running(p)
    try:
        return subprocess.run(["/usr/bin/pgrep", "-if", re.escape(p["name"])], capture_output=True, timeout=10).returncode != 1
    except (OSError, subprocess.SubprocessError):
        return True


def _package(tool: dict[str, Any]) -> dict[str, dict[str, Any]]:
    latest = latest_version(tool["manager"], tool.get("ref") or tool["name"])
    if not newer(latest, tool.get("version"), tool["manager"]):
        return {}
    return {tool["id"]: {"name": tool["name"], "have": tool["version"], "latest": latest}}


def _own(tool: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """A tool that updates itself, looked up where its maker publishes it."""
    latest = clitools.newest(tool)
    return {tool["id"]: {"name": tool.get("title") or tool["name"], "have": tool["version"], "latest": latest}} if newer(latest, tool["version"]) else {}


def _own_updater(app: dict[str, Any]) -> dict[str, dict[str, Any]]:
    latest = macapps.newest(app)
    return {app["id"]: {"name": app["name"], "have": app["version"], "latest": latest}} if latest and macapps.is_newer(latest, app["version"] or "") else {}


def _side_packages(managers: dict[str, Any]) -> list[tuple[dict[str, Any], str]]:
    """pip packages someone added by hand, and what npx keeps. They are not tools of their own, so they have their own page."""
    rows = [({**r, "manager": "uv"}, f"pip:{place['id']}:{r['name']}") for place in managers.get("pip", []) for r in place["packages"] if not r["lock"]]
    return rows + [({**r, "manager": "npm"}, f"npx:{r['id']}") for r in managers.get("npx", []) if not r["lock"]]


def _side(row: dict[str, Any], key: str) -> dict[str, dict[str, Any]]:
    latest = latest_version(row["manager"], row["name"])
    return {key: {"name": row["name"], "have": row["version"], "latest": latest}} if newer(latest, row.get("version"), row["manager"]) else {}


def _homebrew() -> dict[str, dict[str, Any]]:
    """Only refreshes Homebrew's own list; the tool scan that follows reads what is outdated from it."""
    if which("brew") and P.real_home and scan_tools.output(["brew", "update", "--quiet"], 240) is None:
        raise RuntimeError("brew update failed")
    return {}


def _skill_sources(placements: list[dict[str, Any]]) -> dict[tuple[str, str | None], list[dict[str, Any]]]:
    """Original copies (not links) whose repository is on record, grouped by repository and the branch they came from."""
    out: dict[tuple[str, str | None], list[dict[str, Any]]] = {}
    for p in placements:
        url = p.get("url") or ""
        if p["kind"] == "skill" and p["scope"] == "user" and not p["bundle"] and not p["lock"] and not p.get("link") and p["status"] == "ok" and url.startswith("https://"):
            out.setdefault((url, p.get("branch")), []).append(p)
    return out


def _clone(url: str, branch: str | None = None) -> Path:
    folder = private_dir(P.state / "updates") / secrets.token_hex(8)
    if git("clone", "--quiet", "--depth", "1", "--filter=blob:none", "--no-checkout", *(["--branch", branch] if branch else []), "--", url, str(folder)) is None:
        raise RuntimeError("clone failed")
    return folder


def _skills(url: str, group: list[dict[str, Any]], branch: str | None = None) -> dict[str, dict[str, Any]]:
    folder, out = _clone(url, branch) if branch else _clone(url), {}
    trees = {}
    listed, whole = git("-C", str(folder), "ls-tree", "-r", "-d", "HEAD"), git("-C", str(folder), "rev-parse", "HEAD^{tree}")
    if listed is None or not whole:
        raise RuntimeError("its folders could not be listed")
    for line in listed.splitlines():
        meta, _, path = line.partition("\t")
        trees[path] = meta.split()[2]
    if git("-C", str(folder), "ls-tree", "--name-only", "HEAD", "SKILL.md"):          # the repository itself is one skill
        trees["."] = whole.strip()
    for p in group:
        inside = p.get("repo_path")
        if inside not in trees:
            matches = [t for t in trees if t.split("/")[-1] == p["name"] or t == "." and url.rstrip("/").removesuffix(".git").split("/")[-1] == p["name"]]          # when both fit, nobody can tell which one it was
            inside = matches[0] if len(matches) == 1 else None
        if not inside:
            continue
        mine = tree_hash(p["path"])
        if mine != trees[inside]:
            edited, unsure = bool(p.get("repo_hash")) and mine != p["repo_hash"], not p.get("repo_hash")
            if edited and p["repo_hash"] == trees[inside]:
                continue                               # only you changed it; there is nothing new to fetch
            out[p["id"]] = {"name": p["name"], "have": None, "latest": "newer copy", "edited": edited, "unsure": unsure, "mine": mine, "repo": str(folder), "inside": inside, "tree": trees[inside]}
    return out


def staged_skill(entry: dict[str, Any]) -> Path | None:
    """The newer copy of a skill, downloaded on demand."""
    repo, inside = entry["repo"], entry["inside"]
    if not os.path.isdir(repo) or git("-C", repo, "checkout", "--quiet", "HEAD", "--", inside) is None:
        return None
    folder = Path(repo) / inside
    return folder if (folder / "SKILL.md").exists() and tree_hash(folder) == entry["tree"] else None


def _claude_plugins(placements: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    mine = [p for p in placements if p["kind"] == "plugin" and p["apps"][0]["id"] == "claude-code" and p.get("plugin_scope") in ("user", "project") and not p["lock"]]
    if not mine or not P.real_home or not which("claude"):
        return {}
    if scan_tools.output(["claude", "plugin", "marketplace", "update"], 120) is None:
        raise RuntimeError("marketplace update failed")
    known, out, unread = load(P.expand(".claude/plugins/known_marketplaces.json")), {}, []
    for p in mine:
        name, _, market = p["plugin"].partition("@")
        base = Path((known.get(market) or {}).get("installLocation") or "/nonexistent")
        try:
            entry = next((e for e in load(base / ".claude-plugin/marketplace.json").get("plugins", []) if e.get("name") == name), {})
            source = entry.get("source")
            latest = entry.get("version") or (load(base / source / ".claude-plugin/plugin.json").get("version") if isinstance(source, str) else None)
        except ConfigError:
            unread.append(name)
            continue
        if newer(latest, p.get("version")):
            out[p["id"]] = {"name": p["name"], "have": p["version"], "latest": latest}
    if unread:                                               # then what the last check found still counts for those
        raise Partly(f"the list with {unread[0]} can't be read", out)
    return out
