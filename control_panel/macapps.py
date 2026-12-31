"""Regular Mac apps: where each one came from, how it updates, and what it leaves in the Library."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
from typing import Any
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from xml.etree import ElementTree

from . import guard, scan_tools, system
from .paths import P
from .scan_ai import clean, digest, iso

# What people keep in here is not "settings": every container and volume of Docker, and whole virtual machines.
STORES = {"com.docker.docker", "com.docker", "docker", "docker desktop", "com.utmapp.utm", "utm", "com.parallels.desktop.console", "com.vmware.fusion", "org.virtualbox.app.virtualbox", "virtualbox", "dev.orbstack.orbstack", "orbstack"}
SPARKLE = "{http://www.andymatuschak.org/xml-namespaces/sparkle}"
SOURCE = {"cask": "Homebrew", "mas": "App Store", "sparkle": "Its own updater", "self": "Its maker"}
# Where apps keep their own data, by bundle id. Only exact names count, so nothing that belongs to another app is ever offered.
LEFTOVERS = ("Library/Application Support/{id}", "Library/Caches/{id}", "Library/Preferences/{id}.plist", "Library/Logs/{id}", "Library/HTTPStorages/{id}", "Library/HTTPStorages/{id}.binarycookies",
             "Library/WebKit/{id}", "Library/Saved Application State/{id}.savedState", "Library/Application Scripts/{id}", "Library/Containers/{id}", "Library/Application Support/{name}", "Library/Caches/{name}", "Library/Logs/{name}")


def folders() -> list[Path]:
    return [Path("/Applications"), P.home / "Applications"] if P.real_home else [P.home / "Applications"]


def bundles() -> list[Path]:
    """Apps in the Applications folders, and one level down, where some makers put theirs."""
    out = []
    for base in folders():
        for entry in sorted(base.iterdir()) if base.is_dir() else ():
            if entry.name.startswith("."):
                continue
            if entry.suffix == ".app":
                out.append(entry)
            elif entry.is_dir() and not entry.is_symlink():
                try:
                    out += sorted(e for e in entry.iterdir() if e.suffix == ".app")
                except OSError:
                    continue
    return out


def _info(app: Path) -> dict[str, Any]:
    for place in (app / "Contents/Info.plist", *app.glob("Wrapper/*.app/Info.plist")):          # iPad apps keep it in Wrapper
        try:
            return plistlib.loads(place.read_bytes())
        except (OSError, ValueError, plistlib.InvalidFileException):
            continue
    return {}


def _spotlight(app: Path) -> dict[str, Any]:
    try:
        done = subprocess.run(["/usr/bin/mdls", "-plist", "-", "-name", "kMDItemLastUsedDate", "-name", "kMDItemPhysicalSize", "-name", "kMDItemAppStoreAdamID", str(app)], capture_output=True, timeout=15)
        return plistlib.loads(done.stdout)
    except (OSError, ValueError, subprocess.SubprocessError, plistlib.InvalidFileException):
        return {}


def scan(casks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """`casks` are Homebrew's own records: {"token", "apps": […], "version", "latest", "outdated", "desc", "url"}."""
    by_app = {os.path.basename(a).lower(): c for c in casks for a in c["apps"]}
    outdated = _store_updates()
    apps = bundles()
    first = {a.name.lower(): a for a in reversed(sorted(apps, key=lambda a: a.parent != folders()[0]))}         # Homebrew puts apps right in Applications, so another one with the same name is not its
    for name, cask in by_app.items():                        # and it keeps a link to where it put this one
        if places := {os.path.realpath(link) for link in Path(system.BREW, "Caskroom", cask["token"].split("/")[-1]).glob("*/*.app") if link.is_symlink() and link.name.lower() == name}:
            first[name] = next((a for a in apps if os.path.realpath(a) in places), None)          # type: ignore[assignment]
    with ThreadPoolExecutor(8) as pool:
        found = list(pool.map(lambda app: _one(app, by_app.get(app.name.lower()) if first.get(app.name.lower()) == app else None, outdated), apps))
    return [a for a in found if a]


def _store_updates() -> dict[int, str]:
    text = scan_tools.output(["mas", "outdated"], 60) if P.real_home else None
    return {int(i): v for i, v in re.findall(r"(?m)^\s*(\d+)\s.*->\s*([\w.]+)\)", text or "")}


def _one(app: Path, cask: dict[str, Any] | None, outdated: dict[int, str]) -> dict[str, Any] | None:
    info, seen = _info(app), _spotlight(app)
    bundle = str(info.get("CFBundleIdentifier") or "")
    if not bundle or app.is_symlink() or os.path.realpath(app).startswith("/System/"):
        return None
    store_id = seen.get("kMDItemAppStoreAdamID")
    from_store = (app / "Contents/_MASReceipt/receipt").exists() or (app / "Wrapper").is_dir()
    feed = str(info.get("SUFeedURL") or "")
    source = "mas" if from_store else "cask" if cask else "sparkle" if feed.startswith("https://") else "self"
    name = app.stem
    policy = guard.policy(f"app:{bundle.lower()}", name, "application", P.tilde(app), {"bundle_id": bundle})
    if cask:                                                 # a rule for the cask protects the app as well
        token = cask["token"].split("/")[-1]
        policy = guard.strictest(policy, guard.policy(f"brew-cask:{token}", token, "application", None))
        if cask.get("password") and not guard.has_rule(f"brew-cask:{token}"):
            policy = guard.strictest(policy, "NEEDS_USER_SUDO")
    lock = guard.lock_reason(name, bundle, policy_name=policy)
    if not lock and cask and source == "cask" and (others := [os.path.basename(a).removesuffix(".app") for a in cask["apps"] if os.path.basename(a).lower() != app.name.lower()]):
        lock = f"Homebrew installed it together with {', '.join(others)}, and can only update or remove them all at once. In Terminal: brew uninstall --cask {cask['token']}"
    if bundle == "local.mac-control-panel":
        lock = "This is the panel itself"
    elif bundle.startswith("com.apple.") and not from_store:
        lock = "Part of macOS"
    try:
        info_stat = app.stat()
        mine = info_stat.st_uid == os.getuid()
    except OSError:
        return None
    used = seen.get("kMDItemLastUsedDate")
    version = str(info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or "") or None
    newest = outdated.get(int(store_id)) if from_store and store_id else cask["latest"] if cask and cask["outdated"] and is_newer(str(cask["latest"]), version or "0") else None
    via = {"cask": f"Installed with Homebrew ({cask['token']})" if cask else "", "mas": "From the App Store", "sparkle": "Downloaded from its maker; it updates itself", "self": "Downloaded from its maker"}[source]
    return {
        "id": digest("macapp", bundle, app), "kind": "macapp", "name": name, "path": str(app), "desc": clean((cask or {}).get("desc") or ""), "scope": "user", "project": None, "apps": [], "bundle": None,
        "status": "ok", "enabled": True, "version": version, "manager": source, "policy": policy, "lock": lock, "bins": [], "via": via, "bundle_id": bundle, "store_id": store_id if from_store else None,
        "ref": cask["token"] if source == "cask" and cask else None, "url": (cask or {}).get("url"), "feed": feed if source == "sparkle" else None, "size": seen.get("kMDItemPhysicalSize"),
        "opened": used.date().isoformat() if used else None, "added": iso(getattr(info_stat, "st_birthtime", None)), "outdated": bool(newest), "latest": newest, "mine": mine,
        "from_cask": bool(cask), "source": SOURCE[source], "on_request": True, "needed_by": [],
    }


# ------------------------------------------------------------------ newer versions
def newest(app: dict[str, Any]) -> str | None:
    """What the app's own updater would offer, from the list its maker publishes."""
    with urlopen(Request(app["feed"], headers={"User-Agent": "mac-control-panel"}), timeout=20) as reply:
        if urlsplit(reply.url).scheme != "https":
            return None
        data = reply.read(6_000_000)
    if b"<!DOCTYPE" in data[:2000] and b"<!ENTITY" in data:
        return None                          # a list of versions has no use for these, and they can be used to trip up a reader
    versions = []
    for item in ElementTree.fromstring(data).iter("item"):
        if item.find(f"{SPARKLE}channel") is not None:
            continue                         # test versions
        box = item.find("enclosure")
        short = item.findtext(f"{SPARKLE}shortVersionString") or (box.get(f"{SPARKLE}shortVersionString") if box is not None else None) or item.findtext(f"{SPARKLE}version") or (box.get(f"{SPARKLE}version") if box is not None else None)
        if short:
            versions.append(short.strip())
    return versions and max(versions, key=_order) or None


def _order(text: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", text.split("(")[0])]


def is_newer(latest: str, have: str) -> bool:
    return _order(latest) > _order(have) if _order(latest) and _order(have) else False


_RUNS_IT = "([^ ]*/)?(sh|bash|zsh|env|perl|ruby|node|java|[Pp]ython[0-9.]*) "


def running(app: dict[str, Any]) -> bool:
    """Whether the app itself, or one of the helpers inside it, is running. An app can also be a script, and then another program runs it."""
    try:
        return subprocess.run(["/usr/bin/pgrep", "-f", f"^({_RUNS_IT})?{re.escape(app['path'])}/"], capture_output=True, timeout=10).returncode != 1
    except (OSError, subprocess.SubprocessError):
        return True


def leftovers(app: dict[str, Any], others: list[dict[str, Any]]) -> list[Path]:
    """The app's own data in the Library. A name another app also goes by is left out."""
    shared = {o["name"].lower() for o in others if o["path"] != app["path"]}
    maker = ".".join(app["bundle_id"].lower().split(".")[:2])
    ours = app["bundle_id"].lower()
    alike = lambda o: app["name"].lower() in o["name"].lower() or o["name"].lower() in app["name"].lower() or o["bundle_id"].lower().startswith(ours) or ours.startswith(o["bundle_id"].lower())  # noqa: E731
    if any(o["path"] != app["path"] and o["bundle_id"].lower().startswith(maker + ".") and alike(o) for o in others):
        shared.add(app["name"].lower())                      # another edition of it, such as Firefox Developer Edition, keeps its data in the same folder
    if any(o["bundle_id"] == app["bundle_id"] and o["path"] != app["path"] for o in others):
        return []
    out = []
    for pattern in LEFTOVERS:
        if "{name}" in pattern and (app["name"].lower() in shared or len(app["name"]) < 4 or app["name"].lower() in ("google", "microsoft", "adobe", "apple", "code")):
            continue
        path = P.expand(pattern.format(id=app["bundle_id"], name=app["name"]))
        if os.path.lexists(path) and path not in out and _only_settings(path):
            out.append(path)
    return out


def _only_settings(path: Path) -> bool:
    """Not a place where Docker or a virtual machine keeps everything, and nothing that is protected by name."""
    name = path.name.lower().removesuffix(".plist").removesuffix(".savedstate").removesuffix(".binarycookies")
    return name not in STORES and not guard.lock_reason(str(path), os.path.realpath(path))


def size(paths: list[Path]) -> int:
    done = subprocess.run(["/usr/bin/du", "-skc", *map(str, paths)], capture_output=True, text=True, timeout=120) if paths else None
    last = (done.stdout.strip().splitlines() or ["0"])[-1].split() if done else ["0"]
    return int(last[0]) * 1024 if last[0].isdigit() else 0


def movable(path: Path, source: Path | None = None) -> bool:  # noqa: ARG001 - the same question as on Ubuntu
    """Last line of defence before anything is moved: an app in an Applications folder, or one named thing inside a known Library folder."""
    if path.suffix == ".app" and not path.is_symlink():
        return any(path.parent == f or path.parent.parent == f for f in folders())
    homes = {P.expand(p.rpartition("/")[0]) for p in LEFTOVERS}
    return path.parent in homes and path.name not in ("", ".", "..", "Apple") and not path.name.startswith("com.apple.") and _only_settings(path)


def tools() -> list[dict[str, Any]]:
    """The scan as one of the developer-tool groups, which keep their last answer when a listing fails."""
    casks = []
    if scan_tools.which("brew") and P.real_home:
        text = scan_tools.output(["brew", "info", "--json=v2", "--installed", "--cask"], 120)
        if text is None:
            raise RuntimeError("brew info failed")
        casks = [{"token": c["full_token"], "apps": cask_apps(c), "latest": c.get("version"), "outdated": bool(c.get("outdated")), "desc": c.get("desc"), "url": c.get("homepage"), "password": scan_tools.cask_wants_password(c)} for c in json.loads(text)["casks"]]
    return scan(casks)


def cask_apps(cask: dict[str, Any]) -> list[str]:
    return [str(x) for a in cask.get("artifacts") or [] if isinstance(a, dict) for x in a.get("app") or [] if isinstance(x, str)]
