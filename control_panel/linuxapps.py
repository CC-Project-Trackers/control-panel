"""Ubuntu's own software: apps from apt, Snap, Flatpak and AppImage files, and command-line packages from apt.

It answers the same questions as macapps.py. Reading needs no password. Changes go through actions.py, which asks apt first what it
would do and stops when anything else would be removed.
"""

from __future__ import annotations

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import threading
import time
from typing import Any
from urllib.parse import quote
from xml.etree import ElementTree

from . import desktop_files, guard, system
from .macapps import size  # noqa: F401 - the same on both systems
from .paths import P, inside
from .scan_ai import clean, digest, iso
from .system import born

LISTED = ("apt", "snap", "flatpak", "appimage")
SOURCE = {"apt": "apt", "snap": "Snap", "flatpak": "Flatpak", "appimage": "AppImage", "own": "Its own installer"}
# Without these Ubuntu may not start, show its desktop or go online. Nothing here is ever removed or offered.
SYSTEM = re.compile(r"(ubuntu|kubuntu|xubuntu|lubuntu)-(desktop|minimal|standard|server|session|settings|release|drivers|restricted|wallpapers|pro|advantage|keyring|system|core).*|linux-(image|headers|modules|generic|firmware|lowlatency|oem|base|tools|main).*"
                    r"|grub.*|shim.*|efibootmgr|mokutil|initramfs.*|dracut.*|plymouth.*|systemd.*|libsystemd.*|udev|dbus.*|libc6|libc-bin|libpam.*|apt|apt-utils|dpkg|sudo|sudo-rs|polkitd|pkexec|policykit.*|snapd|bash|dash|coreutils.*|rust-coreutils"
                    r"|util-linux|login|passwd|mount|init|python3|python3-minimal|python3\.\d+(-minimal)?|perl-base|network-manager.*|netplan.*|wpasupplicant|openssl|ca-certificates|gnome-shell|gnome-session.*|gnome-control-center|gdm3|mutter.*|gsettings-.*|xwayland"
                    r"|xserver-xorg.*|xorg|nvidia-.*|mesa-.*|libgl.*|cryptsetup.*|lvm2|btrfs-progs|e2fsprogs|dosfstools|zfsutils-linux|language-pack-.*|language-selector.*|tzdata|locales|keyboard-configuration|console-setup.*|apparmor.*|ufw|fwupd.*|pipewire.*|wireplumber|bluez")
SNAP_SYSTEM = re.compile(r"snapd.*|core\d*|bare|gnome-\d.*|gtk-.*|kf\d.*|mesa-.*|snap-store|firmware-updater|prompting-client|desktop-security-center|ubuntu-.*|canonical-livepatch")
PRIORITY = ("required", "important", "standard")


def _say(*argv: str, timeout: int = 60, any_code: bool = False) -> str | None:
    """What a command prints, always in English, or None when it is missing or fails."""
    try:
        done = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=timeout, stdin=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C.UTF-8", "LANGUAGE": ""})
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if any_code or done.returncode == 0 else None


# ------------------------------------------------------------------ apt
_FIELDS = ("Package", "Version", "db:Status-Status", "Priority", "Essential", "Protected", "Section", "Installed-Size", "Homepage", "Maintainer", "Provides", "Pre-Depends", "Depends", "binary:Summary", "Architecture")


def owners(paths: list[str]) -> dict[str, str]:
    """{file: the apt package it belongs to}."""
    out: dict[str, str] = {}
    for line in (_say("dpkg-query", "-S", *paths, any_code=True) or "").splitlines() if paths else ():
        names, _, path = line.rpartition(": ")
        if names and not names.startswith("diversion "):
            out[path] = names.split(",")[0].split(":")[0].strip()
    return out


class Packages:
    """Everything apt has installed, read once per scan."""

    def __init__(self) -> None:
        text = _say("dpkg-query", "-W", "-f", "\\x1f".join("${%s}" % f for f in _FIELDS).replace("\\x1f", "\x1f") + "\x1e") if system.has("dpkg-query") else ""
        if text is None:
            raise RuntimeError("dpkg-query failed")
        self.all: dict[str, dict[str, str]] = {}
        for record in text.split("\x1e"):
            row = dict(zip(_FIELDS, record.strip("\n").split("\x1f")))
            if row.get("db:Status-Status") == "installed":
                self.all.setdefault(row["Package"], row)
        self.manual = set((_say("apt-mark", "showmanual") or "").split())
        self.needed_by = self._needs()

    def _needs(self) -> dict[str, set[str]]:
        """{package: the installed packages that stop working without it}."""
        gives: dict[str, set[str]] = defaultdict(set)
        for name, row in self.all.items():
            gives[name].add(name)
            for other in row["Provides"].split(","):
                if other.strip():
                    gives[re.split(r"[\s(:]", other.strip())[0]].add(name)
        out: dict[str, set[str]] = defaultdict(set)
        for name, row in self.all.items():
            for group in f"{row['Pre-Depends']},{row['Depends']}".split(","):
                found = set().union(*(gives.get(re.split(r"[\s(:]", choice.strip())[0], set()) for choice in group.split("|") if choice.strip()))
                if len(found) == 1 and found != {name}:
                    out[next(iter(found))].add(name)
        return out

    def is_system(self, name: str) -> bool:
        row = self.all.get(name) or {}
        return row.get("Priority") in PRIORITY or "yes" in (row.get("Essential"), row.get("Protected")) or bool(SYSTEM.fullmatch(name))

    def lock(self, name: str) -> str | None:
        if name == "control-panel":
            return "This is the panel itself. To remove it, run in Terminal: sudo apt remove control-panel"
        if self.is_system(name):
            return "Part of Ubuntu. Removing it could stop this computer from working"
        desktop = sorted(n for n in self.needed_by.get(name, ()) if self.is_system(n))
        return f"Ubuntu’s own parts need it ({', '.join(desktop[:3])})" if desktop else None

    def files(self, name: str) -> list[str]:
        for file in (f"/var/lib/dpkg/info/{name}.list", f"/var/lib/dpkg/info/{name}:{self.all.get(name, {}).get('Architecture', '')}.list"):
            try:
                return Path(file).read_text(errors="replace").splitlines()
            except OSError:
                continue
        return []

    def commands(self, name: str) -> list[str]:
        return sorted({os.path.basename(f) for f in self.files(name) if re.fullmatch(r"(/usr)?(/local)?/s?bin/[^/]+|/usr/games/[^/]+", f)})


def simulate(args: list[str]) -> dict[str, Any]:
    """What apt-get would do, without doing it: {"add": […], "remove": […], "newer": {name: version}, "error": …}."""
    argv = ["apt-get", "-s", "-o", "APT::Get::Show-User-Simulation-Note=false", "-o", "Debug::NoLocking=true", *args]
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C.UTF-8", "LANGUAGE": ""})
    except (OSError, subprocess.SubprocessError) as error:
        return {"add": [], "remove": [], "newer": {}, "error": type(error).__name__}
    newer = {m[0].split(":")[0]: m[1] for m in re.findall(r"(?m)^Inst (\S+) \[[^\]]*\] \((\S+)", done.stdout)}
    fresh = [n.split(":")[0] for n in re.findall(r"(?m)^Inst (\S+) \((?:\S+)", done.stdout)]
    said = "; ".join(re.sub(r"^E: ", "", line) for line in done.stderr.splitlines() if line.startswith("E: "))
    return {"add": fresh, "remove": [n.split(":")[0] for n in re.findall(r"(?m)^(?:Remv|Purg) (\S+)", done.stdout)], "newer": newer, "error": (said or "apt did not say why")[:300] if done.returncode else None}


_ONLY = """/usr/bin/awk 'BEGIN{n=split("%s",x," ");for(i=1;i<=n;i++)ok[x[i]]=1} $NF=="**REMOVE**"&&!($1 in ok){print "It would now also remove "$1;bad=1} END{exit bad}'"""
APT = ["pkexec", "/usr/bin/apt-get", "-y", "-o", "DPkg::Lock::Timeout=60", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"]


def apt_command(what: str, names: list[str], *, shown: bool = False) -> list[str]:
    """`--no-remove` makes apt itself stop when an install or update would take something away. For a removal, apt shows its final list to a small check of ours,
    when nothing else can change it any more, and stops if there is more on it than what was chosen. `shown` leaves that check out, for people to read."""
    if not all(re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", name) for name in names):
        raise ValueError("not a package name")
    check = ["-o", "DPkg::Tools::options::/usr/bin/awk::Version=3", "-o", "DPkg::Pre-Install-Pkgs::=" + _ONLY % " ".join(names)]
    return [*APT, *{"remove": [*([] if shown else check), "remove"], "install": ["install", "--no-remove"], "update": ["install", "--only-upgrade", "--no-remove"]}[what], *names]


def has_package(name: str) -> bool:
    return name in _apt()[0].all


def has_service(manager: str, name: str) -> bool:
    """Whether a package runs something in the background by itself."""
    if manager == "snap":
        return any(Path("/etc/systemd/system").glob(f"snap.{name}.*.service"))
    files = _apt()[0].files(name)
    if any(re.search(r"/systemd/(system|user)/[^/]+\.(service|socket|timer)$|^/etc/init\.d/[^/]+$", f) for f in files):
        return True
    from . import clitools                                   # or a service somebody made here starts one of its programs
    programs = [f for f in files if re.fullmatch(r"(/usr)?(/local)?/s?bin/[^/]+", f)]
    return bool(programs) and clitools.background({"places": programs, "bins": [os.path.basename(f) for f in programs]}) is not None


def kept_back(name: str) -> str | None:
    """Why an update may not take this package along by itself."""
    for kind in ("apt", "apt-app"):                          # a rule can be about it as a package or as an app
        if reason := guard.lock_reason(name, policy_name=guard.policy(f"{kind}:{name}", name, "application", None)):
            return reason
    return _apt()[0].lock(name) or ("It runs in the background as a service" if has_service("apt", name) else None)


def apt_lookup(name: str) -> dict[str, str]:
    text = _say("apt-cache", "show", "--no-all-versions", "--", name)
    if not text:
        return {}
    rows = dict(re.findall(r"(?m)^([\w-]+): (.*)$", text.split("\n\n")[0]))
    if rows.get("Package") != name:                          # apt reads a + or - behind a name as an order, and answers about another package
        return {}
    return {"name": name, "version": rows.get("Version", ""), "desc": rows.get("Description") or rows.get("Description-en") or "", "home": rows.get("Homepage", "")}


def lists_date() -> float | None:
    """When Ubuntu last fetched the list of what is available."""
    for place in ("/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/lists"):
        try:
            return os.stat(place).st_mtime
        except OSError:
            continue
    return None


def _maker(row: dict[str, str]) -> str:
    name = re.sub(r"\s*<.*?>|\"", "", row.get("Maintainer", "")).strip()
    return "Ubuntu" if re.search(r"ubuntu|debian|canonical", row.get("Maintainer", ""), re.I) else name[:60]


# ------------------------------------------------------------------ Snap
class _Socket(HTTPConnection):
    """Snap answers questions on a socket file, the way its own command asks them."""

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect("/run/snapd.socket")


def snapd(path: str, timeout: int = 30) -> Any:
    """The answer, or None when Snap is not there. A question it refuses raises."""
    if not os.path.exists("/run/snapd.socket"):
        return None
    link = _Socket("localhost", timeout=timeout)
    try:
        link.request("GET", path)
        reply = json.loads(link.getresponse().read())
    finally:
        link.close()
    if reply.get("type") == "error":
        if reply.get("status-code") == 404 or (reply.get("result") or {}).get("kind") == "snap-not-found":
            return []
        raise RuntimeError(str((reply.get("result") or {}).get("message") or "Snap did not answer")[:200])
    return reply.get("result")


def snaps() -> list[dict[str, Any]]:
    found = snapd("/v2/snaps")
    if found is None and system.has("snap") and any(Path("/snap").glob("*/current")):
        raise RuntimeError("Snap does not answer")           # it is restarting, which does not mean that everything is gone
    return [s for s in found or [] if s.get("status") == "active"]


def snap_lookup(name: str) -> dict[str, Any] | None:
    try:
        found = snapd(f"/v2/find?name={quote(name)}")
    except (OSError, ValueError, RuntimeError):
        return None
    if found is None:
        return None
    hit = next((s for s in found if s.get("name") == name), None)
    return {"name": name, "version": hit.get("version", ""), "desc": hit.get("summary", ""), "home": hit.get("store-url") or hit.get("website") or "", "classic": hit.get("confinement") == "classic", "maker": (hit.get("publisher") or {}).get("display-name", "")} if hit else {}


# ------------------------------------------------------------------ Flatpak
def _columns(*args: str, columns: str, timeout: int = 60) -> list[list[str]] | None:
    text = _say("flatpak", *args, f"--columns={columns}", timeout=timeout)
    wide = columns.count(",") + 1                         # it leaves out empty ones at the end
    return None if text is None else [[*line.split("\t"), *[""] * wide][:wide] for line in text.splitlines() if "\t" in line]


def flatpaks() -> list[dict[str, str]]:
    if not system.has("flatpak"):
        return []
    rows = _columns("list", "--app", columns="application,name,version,origin,installation,size,arch,branch,description")
    if rows is None:
        raise RuntimeError("flatpak could not list its apps")
    return [dict(zip(("id", "name", "version", "origin", "where", "size", "arch", "branch", "about"), row)) for row in rows]


def _bytes(text: str) -> int | None:
    match = re.match(r"([\d.,]+)\s*([kMGT]?)i?B", text.replace("\u00a0", " "))
    return int(float(match.group(1).replace(",", ".")) * {"": 1, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12}[match.group(2)]) if match else None


def flatpak_lookup(name: str) -> dict[str, str] | None:
    try:
        done = subprocess.run(["flatpak", "remote-info", "flathub", name], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C.UTF-8", "LANGUAGE": ""})
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode:
        return {} if re.search(r"No such ref|Can't find ref|not found|Nothing matches", done.stderr) else None
    version = re.search(r"(?m)^\s*Version: (.+)$", done.stdout)
    return {"name": name, "version": version.group(1).strip() if version else "", "desc": next((line.strip() for line in done.stdout.splitlines() if line.strip()), ""), "home": f"https://flathub.org/apps/{name}"}


def remotes() -> set[str]:
    return set((_say("flatpak", "remotes", "--columns=name") or "").split()) if system.has("flatpak") else set()


# ------------------------------------------------------------------ AppImage files
def _appimage_places() -> list[Path]:
    return [P.home, *(P.expand(f) for f in ("Applications", "AppImages", "Apps", "bin", ".local/bin", "Downloads", "Desktop"))]


def is_appimage(path: str | Path | None) -> bool:
    if not path or not str(path).startswith("/") or not os.path.isfile(path):
        return False
    try:
        with open(path, "rb") as handle:
            head = handle.read(11)
    except OSError:
        return False
    return head[:4] == b"\x7fELF" and head[8:10] == b"AI" and head[10] in (1, 2)


# ------------------------------------------------------------------ putting it together
def _opened() -> dict[str, str]:
    """When GNOME last saw each app in use, by the name of its menu file. It only remembers apps it counts as used often."""
    try:
        root = ElementTree.fromstring(P.expand(".local/share/gnome-shell/application_state").read_bytes())
    except (OSError, ElementTree.ParseError):
        return {}
    return {a.get("id", ""): iso(float(a.get("last-seen", 0))) or "" for a in root.iter("application") if re.fullmatch(r"\d+", a.get("last-seen", ""))}


def _row(kind: str, name: str, path: str, *, manager: str, ref: str | None, inventory: str, lock: str | None, **more: Any) -> dict[str, Any]:
    policy = guard.policy(inventory, name, "application", P.tilde(path))
    if inventory.startswith("apt-app:"):                     # a rule can also name the package itself
        policy = guard.strictest(policy, guard.policy(f"apt:{ref}", name, "application", P.tilde(path)))
        more["held"] = more.get("held") or guard.look_only(f"apt:{ref}")
    base = {"id": digest(kind, manager, ref or path), "kind": kind, "name": name, "path": path, "desc": "", "scope": "user", "project": None, "apps": [], "bundle": None, "status": "ok", "enabled": True, "version": None,
            "manager": manager, "policy": policy, "lock": lock or guard.lock_reason(name, ref, policy_name=policy), "bins": [], "via": "", "ref": ref, "url": None, "size": None, "opened": None, "added": None,
            "outdated": False, "latest": None, "mine": manager == "appimage", "source": None, "on_request": True, "needed_by": [], "store_id": None}
    return {**base, **more, "desc": clean(more.get("desc") or "")}


failed: list[str] = []          # stores that did not answer the last time; the panel keeps what it knew about those
_scan = threading.Lock()
_last: tuple[float, "Packages", dict[str, str]] | None = None


def _apt(max_age: float = 20) -> tuple[Packages, dict[str, str]]:
    """The packages, and the newer versions Ubuntu already knows of. Both lists of the panel are made from the same look."""
    global _last
    with _scan:
        if not _last or time.monotonic() - _last[0] > max_age:
            found = Packages()
            look = simulate(["upgrade", "--with-new-pkgs"]) if system.has("apt-get") and found.all else {"newer": {}, "error": None}
            newer = look["newer"] if not look["error"] or not _last else {n: v for n, v in _last[2].items() if n in found.all and found.all[n]["Version"] == _last[1].all.get(n, {}).get("Version")}          # when apt can't say it now, what it said before still counts
            _last = (time.monotonic(), found, newer)
        return _last[1], _last[2]


def _apt_facts(apt: Packages, newer: dict[str, str], name: str) -> dict[str, Any]:
    row = apt.all[name]
    home = row["Homepage"]
    return {"version": row["Version"], "size": int(row["Installed-Size"] or 0) * 1024, "url": home if home.startswith("https://") else None, "source": _maker(row), "bins": apt.commands(name)[:60],
            "outdated": name in newer, "latest": newer.get(name), "needed_by": sorted(apt.needed_by.get(name, ())), "via": "Installed with apt" + (" from Ubuntu" if _maker(row) == "Ubuntu" else f", made by {_maker(row)}" if _maker(row) else "")}


def tools() -> list[dict[str, Any]]:
    """Regular apps. The panel shows them on the same page as a Mac's apps."""
    failed.clear()
    with ThreadPoolExecutor(3) as pool:
        apt_, others = pool.submit(_apt), {"snap": pool.submit(snaps), "flatpak": pool.submit(flatpaks)}
        apt, newer = apt_.result()
        lists: dict[str, list[dict[str, Any]]] = {}
        for name, job in others.items():
            try:
                lists[name] = job.result()
            except (OSError, ValueError, RuntimeError):
                lists[name] = []
                failed.append(name)
    snap_list, flatpak_list = lists["snap"], lists["flatpak"]
    menu, opened, out = desktop_files.entries(fresh=True), _opened(), []
    owner = owners([e["path"] for e in menu.values() if not e["snap"] and not e["flatpak"] and e["path"].startswith("/usr/")])
    by: dict[tuple[str, str], list[tuple[str, dict[str, Any]]]] = defaultdict(list)
    for file, entry in menu.items():
        key = ("snap", entry["snap"]) if entry["snap"] else ("flatpak", entry["flatpak"]) if entry["flatpak"] else ("apt", owner[entry["path"]]) if entry["path"] in owner \
            else ("appimage", os.path.realpath(entry["program"])) if is_appimage(entry["program"]) else ("own", entry["path"])
        by[key].append((file, entry))
    seen = lambda key: max((opened.get(file, "") for file, _ in by.get(key, ())), default="") or None  # noqa: E731
    menu_name = lambda key, other: min((e["name"] for _, e in by.get(key, ())), key=len, default=other)  # noqa: E731
    for (manager, ref), found in by.items():
        if manager == "apt" and ref in apt.all:
            facts, first = _apt_facts(apt, newer, ref), found[0][1]
            out.append(_row("macapp", menu_name((manager, ref), ref), first["path"], manager="apt", ref=ref, inventory=f"apt-app:{ref}", lock=apt.lock(ref), **{**facts, "desc": apt.all[ref]["binary:Summary"] or first["about"], "opened": seen((manager, ref))}))
        elif manager == "own":
            first = found[0][1]
            web = "--app-id=" in first["exec"] or "--app=" in first["exec"]
            out.append(_row("macapp", first["name"], first["path"], manager="own", ref=None, inventory=f"own-app:{found[0][0]}", desc=first["about"], opened=seen((manager, ref)), source="Your browser" if web else None,
                            via="A web page saved as an app by your browser" if web else "Put here by its own installer or by you", lock="Remove it from inside your browser, on its apps page" if web else "Remove it with its own uninstaller; the panel only shows it"))
    for s in snap_list:
        if s.get("type", "app") != "app" and not by.get(("snap", s["name"])):
            continue
        name, key = s["name"], ("snap", s["name"])
        base = s.get("type", "app") != "app" or bool(SNAP_SYSTEM.fullmatch(name))
        out.append(_row("macapp", menu_name(key, s.get("title") or name), f"/snap/{name}/current", manager="snap", ref=name, inventory=f"snap:{name}", desc=s.get("summary"), version=s.get("version"), size=s.get("installed-size"),
                        source=(s.get("publisher") or {}).get("display-name") or s.get("developer"), url=s.get("store-url") or f"https://snapcraft.io/{name}", added=str(s.get("install-date") or "")[:10] or None, opened=seen(key),
                        bins=[a["name"] if a["name"] == name else f"{name}.{a['name']}" for a in s.get("apps") or [] if not a.get("daemon")], classic=s.get("confinement") == "classic", via="Installed with Snap",
                        revision=s.get("revision"), held="Held back in Snap, so it stays at this version" if s.get("hold") else None, status="broken" if s.get("broken") else "ok", problem=s.get("broken") or None,
                        lock="Part of Ubuntu. Removing it could stop this computer from working" if base else None))
    for f in flatpak_list:                                   # the same app can be here twice: for you and for everybody, or in two versions
        user, key = f["where"] == "user", ("flatpak", f["id"])
        place = (P.home / ".local/share/flatpak" if user else Path("/var/lib/flatpak")) / "app" / f["id"]
        out.append(_row("macapp", menu_name(key, f["name"] or f["id"]), str(place), manager="flatpak", ref=f["id"], inventory=f"flatpak:{f['id']}", desc=f.get("about"), version=f["version"] or None, size=_bytes(f["size"]), source=f["origin"],
                        url=f"https://flathub.org/apps/{f['id']}" if f["origin"] == "flathub" else None, opened=seen(key), via="Installed with Flatpak" + (", for you only" if user else ""), origin=f["origin"], user=user, installation=f["where"], lock=None if f["where"] in ("user", "system") else f"It is in “{f['where']}”, a Flatpak folder that was set up separately. The panel only shows it",
                        id=digest("macapp", "flatpak", f["where"], f["id"], f["arch"], f["branch"]), copy=f"{f['id']}/{f['arch']}/{f['branch']}" if f["arch"] and f["branch"] else f["id"]))
    images = {ref: found[0][1] for (manager, ref), found in by.items() if manager == "appimage"}
    for folder in _appimage_places():
        for file in sorted(folder.glob("*")) if folder.is_dir() else ():
            if file.suffix.lower() == ".appimage" and is_appimage(file):
                images.setdefault(os.path.realpath(file), {})
    for path, entry in images.items():
        info, stem = os.stat(path), Path(path).name.removesuffix(".AppImage").removesuffix(".appimage")
        version = re.search(r"\d+(?:\.\d+)+", stem)
        name = entry.get("name") or re.split(r"[-_ ]v?\d", stem)[0].replace("_", " ")
        ours = Path(path).is_relative_to(P.home) and os.access(os.path.dirname(path), os.W_OK)
        out.append(_row("macapp", name, path, manager="appimage", ref=None, inventory=f"appimage:{name}", desc=entry.get("about"), version=version.group(0) if version else None, size=info.st_size, added=iso(born(info)), via="One file you downloaded", mine=ours, stamp=_stamp(path),
                        lock=None if ours else "It is outside your home folder, so removing it needs your password", opened=seen(("appimage", path))))
    return sorted(out, key=lambda a: a["name"].lower())


def _stamp(path: str) -> str | None:
    try:
        info = os.stat(path)
        return f"{info.st_ino} {info.st_size} {info.st_mtime_ns}"
    except OSError:
        return None


def replaced(app: dict[str, Any]) -> bool:
    """Whether another file is in the place of a downloaded app since the list was made."""
    return app["manager"] == "appimage" and (not is_appimage(app["path"]) or app.get("stamp") != _stamp(app["path"]))


def packages() -> list[dict[str, Any]]:
    """Command-line packages someone chose to install, without what Ubuntu itself brought or needs."""
    apt, newer = _apt()
    menu = desktop_files.entries()
    apps = set(owners([e["path"] for e in menu.values() if not e["snap"] and not e["flatpak"] and e["path"].startswith("/usr/")]).values())
    out = []
    for name in sorted(apt.manual & set(apt.all)):
        if name in apps or apt.lock(name):
            continue
        out.append(_row("apt", name, f"/usr/share/doc/{name}", manager="apt", ref=name, inventory=f"apt:{name}", lock=None, desc=apt.all[name]["binary:Summary"], **_apt_facts(apt, newer, name)))
    return out


def rest(tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Updates for Ubuntu itself, which its own updater installs."""
    apt, newer = _apt()
    mine = {t["ref"] for t in tools if t["manager"] == "apt"}
    return {"updates": len([n for n in newer if n not in mine]), "date": lists_date(), "restart": os.path.exists("/run/reboot-required"), "updater": bool(updater())}


def updater() -> list[str] | None:
    return next(([c] for c in ("update-manager",) if system.has(c)), None)


def forget_scan() -> None:
    """After a change, so the next look is a new one."""
    global _last
    _last = None
    desktop_files.forget()


# ------------------------------------------------------------------ newer versions
def snap_updates(apps: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    mine = {a["ref"]: a for a in apps if a["manager"] == "snap" and not a.get("held")}
    found = snapd("/v2/find?select=refresh", 60) if mine else []
    if found is None:
        raise RuntimeError("Snap does not answer")
    return {mine[s["name"]]["id"]: {"name": mine[s["name"]]["name"], "have": mine[s["name"]]["version"], "latest": s.get("version") or "newer version"} for s in found or [] if s.get("name") in mine}


def flatpak_updates(apps: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out = {}
    for user in sorted({bool(a.get("user")) for a in apps if a["manager"] == "flatpak"}):
        rows = _columns("remote-ls", "--updates", "--app", "--user" if user else "--system", columns="application,arch,branch,version", timeout=120)
        if rows is None:
            raise RuntimeError("flatpak could not look for updates")
        for a in apps:
            if a["manager"] == "flatpak" and bool(a.get("user")) == user and (row := next((r for r in rows if a["copy"] in ("/".join(r[:3]), r[0])), None)):
                out[a["id"]] = {"name": a["name"], "have": a["version"], "latest": row[3] if row[3] and row[3] != a["version"] else "newer build"}
    return out


def newest(app: dict[str, Any]) -> str | None:
    return None


def is_newer(latest: str, have: str) -> bool:
    return latest != have


# ------------------------------------------------------------------ before anything is removed
def running(app: dict[str, Any]) -> bool:
    """Whether the app is open right now."""
    if app["manager"] == "flatpak":
        said = _say("flatpak", "ps", "--columns=application")
        return said is None or app["ref"] in (line.strip() for line in said.splitlines())          # what can't be looked up counts as open
    programs = system.programs_running()
    if app["manager"] == "snap":
        return any(p.startswith(f"/snap/{app['ref']}/") for p in programs.values())
    if app["manager"] == "appimage":
        for pid in programs:
            try:
                if f"APPIMAGE={app['path']}".encode() in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0"):
                    return True
            except OSError:
                continue
        return app["path"] in programs.values()
    own = {f for f in _apt()[0].files(app["ref"]) if f.startswith(("/usr/", "/opt/", "/bin/"))} if app["manager"] == "apt" else set()
    for pid, program in programs.items():
        if program in own:
            return True
        if re.match(r"(python|perl|ruby|node|bash|dash|sh|gjs)[\d.]*(-console)?$", os.path.basename(program)):          # a script: its file is the first word after the program and its options
            try:
                words = Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="replace").split("\0")[1:]
                script = os.path.join(os.readlink(f"/proc/{pid}/cwd"), next((w for w in words if w and not w.startswith("-")), ""))
            except OSError:
                continue
            if script in own or os.path.realpath(script) in own:
                return True
    return False


def launch(app: dict[str, Any]) -> bool:
    """Open it the way the app menu does."""
    if app["manager"] == "flatpak":
        where = app.get("installation") or ("user" if app.get("user") else "system")
        return system.start("flatpak", "run", f"--{where}" if where in ("user", "system") else f"--installation={where}", app.get("copy") or app["ref"])
    if app["manager"] == "appimage":
        return not replaced(app) and os.access(app["path"], os.X_OK) and system.start(app["path"])
    file = next((e["path"] for e in desktop_files.entries().values() if e["path"] == app["path"] or (app["manager"] == "snap" and e["snap"] == app["ref"])), None)
    return bool(file) and system.start("gio", "launch", file)


def leftovers(app: dict[str, Any], others: list[dict[str, Any]]) -> list[Path]:
    """Data that stays behind. Only Flatpak keeps each app's data in one folder that is certainly its own. `others` are the apps that stay: a second copy of the same app uses the same data."""
    if app["manager"] == "appimage":
        return menu_files(app)
    if any(o.get("manager") == "flatpak" and o["ref"] == app["ref"] and o["id"] != app["id"] for o in others):
        return []
    path = P.expand(f".var/app/{app['ref']}") if app["manager"] == "flatpak" else None
    return [path] if path and path.is_dir() and not path.is_symlink() else []


def menu_files(app: dict[str, Any]) -> list[Path]:
    """The menu entry of a downloaded app file, which leads nowhere once the file is gone."""
    return [Path(e["path"]) for e in desktop_files.entries().values() if e["program"] and os.path.realpath(e["program"]) == app["path"] and inside(e["path"], P.home)]


def movable(path: Path, source: Path | None = None) -> bool:
    """Last line of defence before anything is moved: one downloaded app file, or one Flatpak app's data. `source` is where it is now, when it goes back."""
    if path.suffix.lower() == ".appimage" or path.parent != P.expand(".var/app") and is_appimage(source or path):
        return path.is_relative_to(P.home) and not path.is_symlink() and not path.is_dir()
    if path.suffix == ".desktop":
        return path.parent == P.expand(".local/share/applications")
    return path.parent == P.expand(".var/app") and bool(re.fullmatch(r"[A-Za-z_][\w-]*(\.[\w-]+){2,}", path.name))


# ------------------------------------------------------------------ the full inventory
class Library:
    """Search over everything on this computer: every package, snap, Flatpak part and background service. Read when it is asked for."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._made = 0.0
        self._rows: list[tuple[str, dict[str, Any]]] = []
        self._domains: list[dict[str, Any]] = []

    def _load(self) -> None:
        with self._lock:
            if self._made and time.monotonic() - self._made < 120:
                return
            sections: list[tuple[str, str, list[dict[str, Any]]]] = [("apt", "Ubuntu packages", self._apt()), ("snap", "Snaps", self._snaps()), ("flatpak", "Flatpak apps and parts", self._flatpaks()), ("services", "Background services", self._services())]
            rows = [{**{k: None for k in ("id", "category", "version", "path", "update_policy")}, "notes": "", **r, "domain": d} for d, _, found in sections for r in found]
            self._rows = [(" ".join(str(r[k] or "") for k in ("name", "source", "path", "notes")).lower(), r) for r in rows]
            self._domains = [{"id": d, "title": title, "count": len(found), "synced": None} for d, title, found in sections]
            self._made = time.monotonic()

    @staticmethod
    def _apt() -> list[dict[str, Any]]:
        try:
            apt = _apt()[0]
        except RuntimeError:
            return []
        return [{"name": n, "source": r["Section"], "version": r["Version"], "notes": r["binary:Summary"]} for n, r in sorted(apt.all.items())]

    @staticmethod
    def _snaps() -> list[dict[str, Any]]:
        try:
            return [{"name": s["name"], "source": (s.get("publisher") or {}).get("display-name") or "", "version": s.get("version"), "path": f"/snap/{s['name']}", "notes": s.get("summary") or ""} for s in snaps()]
        except (OSError, ValueError, RuntimeError):
            return []

    @staticmethod
    def _flatpaks() -> list[dict[str, Any]]:
        rows = _columns("list", columns="application,name,version,origin,description") if system.has("flatpak") else []
        return [{"name": r[0], "source": r[3], "version": r[2], "notes": " · ".join(x for x in (r[1], r[4]) if x)} for r in rows or []]

    @staticmethod
    def _services() -> list[dict[str, Any]]:
        out = []
        for who, flag in (("Ubuntu", "--system"), ("Your account", "--user")):
            for line in (_say("systemctl", flag, "list-unit-files", "--type=service,timer", "--state=enabled", "--no-legend", "--no-pager", "--plain") or "").splitlines():
                if line.split():
                    out.append({"name": line.split()[0], "source": who, "notes": "Starts by itself"})
        return out

    def search(self, text: str, domain: str, offset: int) -> dict[str, Any]:
        self._load()
        words = text.lower().split()
        hits = [row for blob, row in self._rows if (not domain or row["domain"] == domain) and all(w in blob for w in words)]
        return {"total": len(hits), "rows": hits[offset:offset + 100], "domains": self._domains}


