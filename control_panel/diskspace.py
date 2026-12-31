"""What developer tools take up on the disk, and what of it can go because it is downloaded or built again when it is needed.

Only measures. Clearing goes through a normal plan, and only for places this file knows.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from functools import partial
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
import time
from typing import Any

from . import guard, lockfiles, scan_tools, system
from .apps import which
from .paths import P, inside, is_dataless, private_dir, read_text, write_private

OLD_DAYS = 90
KEPT_DAYS = 30
MADE = 2                                                 # what an earlier version of the panel measured could name a bigger folder than this one would clear
SMALL = 5_000_000                                        # not worth a line
MAC = not system.LINUX

# id: (name, folders, what it is, the tool's own command or None to empty the folders, a running program that uses it)
CACHES: dict[str, tuple[str, list[str], str, list[str] | None, str | None]] = {
    "brew": ("Homebrew downloads", ["Library/Caches/Homebrew/downloads"] if MAC else [".cache/Homebrew/downloads"], "Files Homebrew already installed from. The tools themselves stay, and so do their old versions.", None, r"brew(\.rb|\.sh)? (install|reinstall|upgrade|fetch|bundle)( |$)"),
    "npm": ("npm downloads", [".npm/_cacache"], "Packages npm already installed from.", ["npm", "cache", "clean", "--force", "--cache", "{up}"], None),
    "pnpm": ("pnpm downloads no project uses", ["Library/pnpm/store"] if MAC else [".local/share/pnpm/store"], "pnpm keeps one shared copy of each package. Only the ones nothing uses any more go, so this can free less than its size.", ["pnpm", "store", "prune", "--store-dir", "{}"], None),
    "yarn": ("Yarn downloads", ["Library/Caches/Yarn"] if MAC else [".cache/yarn"], "Packages Yarn already installed from.", None, None),
    "bun": ("Bun downloads", [".bun/install/cache"], "Packages Bun already installed from.", None, r"bun (install|add|update)"),
    "deno": ("Deno downloads", [f"{'Library/Caches' if MAC else '.cache'}/deno/{part}" for part in ("deps", "remote", "gen", "npm")], "Code Deno fetched for scripts. It is fetched again when a script runs. What your scripts saved stays.", None, r"(^|/)deno( |$)"),
    "uv": ("uv downloads nothing uses", [".cache/uv"], "Old packages and leftover environments. uv keeps what is still in use, so this can free less than its size.", ["uv", "cache", "prune", "--cache-dir", "{}"], r"\.cache/uv/"),
    "pip": ("pip downloads", ["Library/Caches/pip"] if MAC else [".cache/pip"], "Packages pip already installed from.", None, None),
    "cargo": ("Cargo downloads", [".cargo/registry/cache", ".cargo/registry/src"], "Source code of Rust packages. Cargo fetches it again for the next build.", None, r"(^|/)cargo( |$)"),
    "gobuild": ("Go build files", ["Library/Caches/go-build"] if MAC else [".cache/go-build"], "Half-finished pieces of earlier builds. The next build takes a little longer.", None, r"(^|/)go (build|install|test|run)( |$)"),
    "gomod": ("Go downloads", ["go/pkg/mod"], "Source code of Go packages. Go fetches it again for the next build.", ["/usr/bin/env", "GOMODCACHE={}", "go", "clean", "-modcache"], r"(^|/)go (build|install|test|run)( |$)"),
    "gradle": ("Gradle downloads and build files", [".gradle/caches"], "For Android and Java projects. The next build fetches them again and takes longer.", None, r"GradleDaemon"),
    "xcode": ("Xcode build files", ["Library/Developer/Xcode/DerivedData"], "Xcode makes them again. The next build of each app takes longer.", None, r"Xcode[^/]*\.app/Contents/MacOS/Xcode|(^|/)xcodebuild( |$)"),
    "swift": ("Swift package downloads", ["Library/Caches/org.swift.swiftpm"], "Packages for Swift projects. They are fetched again for the next build.", None, r"Xcode[^/]*\.app/Contents/MacOS/Xcode|(^|/)xcodebuild( |$)"),
    "nodegyp": ("Node build files", ["Library/Caches/node-gyp"] if MAC else [".cache/node-gyp"], "Needed only while a package is being built.", None, None),
    "electron": ("Electron downloads", ["Library/Caches/electron", "Library/Caches/electron-builder"] if MAC else [".cache/electron", ".cache/electron-builder"], "Used by projects that build desktop apps. Fetched again for the next build.", None, None),
}
# Only shown: (name, folder, why the panel leaves it alone)
SHOWN: list[tuple[str, str, str]] = [
    ("AI models from Hugging Face", ".cache/huggingface", "Models your tools use. They are big and slow to download again."),
    ("AI models in Ollama", ".ollama/models", "Remove one with: ollama rm and its name."),
    ("AI models in LM Studio", ".lmstudio/models", "Remove them inside LM Studio."),
    ("Browsers for automated tests", "Library/Caches/ms-playwright" if MAC else ".cache/ms-playwright", "Tests stop working without them until they are installed again."),
    *([("Docker’s disk", "Library/Containers/com.docker.docker/Data/vms", "Images, containers and databases. Remove what you don’t need inside Docker."),
       ("Phone simulators", "Library/Developer/CoreSimulator", "Remove them in Xcode’s settings."), ("Android tools", "Library/Android/sdk", "Remove parts inside Android Studio.")] if MAC else
      [("Flatpak apps and their data", ".var/app", "Goes away when you uninstall the app."), ("Android tools", "Android/Sdk", "Remove parts inside Android Studio.")]),
]
_NEVER = re.compile(r"/\.cache/huggingface(/|$)|/UTM(/|$)", re.I)
_SKIP = {"node_modules", ".git", ".venv", "venv", "target", "__pycache__", ".cache"}          # made by tools, and big. In any other folder a change says that somebody worked on it, also in a hidden one


class CannotTell(Exception):
    """Something could not be measured, which is not the same as nothing being there."""


def size(folder: Path, timeout: int = 90) -> int | None:
    try:
        done = subprocess.run(["/usr/bin/du", "-sk", str(folder)], capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return int(done.stdout.split()[0]) * 1024 if done.stdout[:1].isdigit() else None


def may_clear(path: str | Path) -> bool:
    """A real folder in the home folder that no rule protects. When it is a link, or a folder above it is, it leads to a place nobody meant."""
    path = Path(path)
    home, real = os.path.realpath(P.home), os.path.realpath(path)
    return path.is_dir() and inside(path, P.home) and real == os.path.normpath(os.path.join(home, os.path.relpath(path, P.home))) != home and not _left_alone(real) and not _mounted(real)


def _left_alone(real: str) -> bool:
    return bool(_NEVER.search(real) or guard.protected(real) or any(f"/{folder}/".lower() in f"{real}/".lower() for folder in guard.folders("older_folders")))


def belongs(key: str, path: str | Path) -> bool:
    """Whether this is one of the folders the panel clears for this line. The measurement is a file, and it can be older than the list above."""
    return os.path.normpath(path) in {str(P.expand(f)) for f in CACHES[key][1]}


def _mounted(folder: str) -> bool:
    """Whether another disk, or a folder from somewhere else, hangs in this one. Clearing it would go on in there."""
    try:
        if MAC:
            said = subprocess.run(["/sbin/mount"], capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)
            places = re.findall(r"(?m)^.* on (/.*) \([^()]*\)$", said.stdout) if said.returncode == 0 else []
        else:
            places = [re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), line.split()[4]) for line in Path("/proc/self/mountinfo").read_text().splitlines()]
    except (OSError, IndexError, subprocess.SubprocessError):
        return True
    return any(inside(place, folder) for place in places) or not places


def in_use(pattern: str | None) -> bool:
    if not pattern:
        return False
    return subprocess.run(["/usr/bin/pgrep", "-U", str(os.getuid()), "-f", pattern], capture_output=True, timeout=10).returncode != 1        # 1 is "nothing found"; anything else means it could not look


_open: tuple[float, frozenset[str] | None] = (0.0, None)


def _open_now() -> frozenset[str] | None:
    """Every file and folder that a program of yours has open, works in or was started with. None when the system does not say."""
    out: set[str] = set()
    told = lambda cwd, words: {os.path.normpath(os.path.join(cwd, w)) for w in words if w and w[0] not in "-/" and len(w) < 1000}  # noqa: E731 - `node app/server.js`, started one folder up
    if not MAC:
        for process in Path("/proc").glob("[0-9]*"):
            if process.name == str(os.getpid()):
                continue
            try:
                if process.stat().st_uid != os.getuid():
                    continue
                out |= told(os.readlink(process / "cwd"), (process / "cmdline").read_bytes().decode(errors="replace").split("\0")[:40])
                for link in (process / "cwd", process / "exe", *(process / "fd").iterdir()):
                    try:
                        out.add(os.readlink(link))
                    except FileNotFoundError:
                        continue
            except (FileNotFoundError, ProcessLookupError):          # it has ended
                continue
            except PermissionError:                       # a program that shields itself, such as a password agent
                continue
        return frozenset(out) or None
    try:
        done = subprocess.run(["/usr/sbin/lsof", "-w", "-n", "-P", "-u", str(os.getuid()), "-F", "pfn"], capture_output=True, text=True, errors="replace", timeout=30, stdin=subprocess.DEVNULL)
        running = subprocess.run(["/bin/ps", "-x", "-U", str(os.getuid()), "-o", "pid=,command="], capture_output=True, text=True, errors="replace", timeout=30, stdin=subprocess.DEVNULL).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    process, what, works = "", "", {}
    for line in done.stdout.splitlines():
        if line[:1] == "p":
            process = line[1:]
        elif line[:1] == "f":
            what = line[1:]
        elif line[:2] == "n/" and process != str(os.getpid()):
            out.add(line[1:])
            if what == "cwd":
                works[process] = line[1:]
    for line in running.splitlines():
        pid, _, words = line.strip().partition(" ")
        if pid in works:
            out |= told(works[pid], words.split()[:40])
    return frozenset(out) or None


def worked_in(folder: str | Path, *, fresh: bool = False) -> bool:
    """Whether a running program works in this folder or has something in it open, also when its command does not say so. When nobody can tell, it counts as yes."""
    global _open
    if fresh or time.monotonic() - _open[0] > 5:
        _open = (time.monotonic(), _open_now())
    real = os.path.realpath(folder)
    return _open[1] is None or any(inside(place, real) for place in _open[1])


def holds_protected(folder: Path) -> str | None:
    """The name of something protected that has parts in this folder: those are never cleared, not even from a cache."""
    for word in guard.words():
        try:
            done = subprocess.run(["/usr/bin/find", str(folder), "-mindepth", "1", "-iname", f"*{re.sub(r'([][*?])', r'[\1]', word)}*", "-print", "-quit"], capture_output=True, timeout=90, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired):
            return guard.protected(word)
        if done.stdout or done.returncode:
            return guard.protected(word)
    return None


def _row(id_: str, group: str, name: str, about: str, bytes_: int | None, **more: Any) -> dict[str, Any]:
    return {"id": id_, "group": group, "name": name, "about": about, "size": bytes_, "why": None, "tick": False, **more}


def _cache(key: str) -> dict[str, Any] | None:
    name, folders, about, command, busy = CACHES[key]
    places = [P.expand(f) for f in folders if P.expand(f).is_dir()]
    if not places:
        return None
    if command and not which(next(w for w in command if w != "/usr/bin/env" and "=" not in w)):
        raise CannotTell(name)
    sizes = [size(p) for p in places]
    if None in sizes:
        raise CannotTell(name)
    total = sum(sizes)  # type: ignore[arg-type]
    if total < SMALL:
        return None
    held = next((w for p in places if (w := holds_protected(p))), None)
    why = f"It holds parts of {held}, and {guard.kept(held)}" if held else "It is in use right now" if in_use(busy) else None if all(may_clear(p) for p in places) else "It is not where the panel expects it"
    return _row(key, "again", name, about, total, why=why, tick=not why, paths=[P.tilde(p) for p in places])


def command(key: str, places: list[str]) -> list[str] | None:
    """The tool's own command, told to work on exactly the folder that was measured. Its settings can name another one."""
    words = CACHES[key][3]
    return [w.replace("{up}", os.path.dirname(places[0])).replace("{}", places[0]) for w in words] if words else None


def _docker_says(*args: str) -> str:
    program = which("docker") if P.real_home else None
    if not program:
        raise CannotTell("Docker")
    try:
        done = subprocess.run([program, *args], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL, env=scan_tools.env())
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CannotTell("Docker") from error
    if done.returncode:
        raise CannotTell("Docker")
    return done.stdout


def docker_is_here() -> bool:
    """Docker can also be set up to work on another computer. The panel only clears this one."""
    try:
        said = scan_tools.env()                              # a chosen context goes before an address
        return re.match(r"(unix|npipe)://", not said.get("DOCKER_CONTEXT") and said.get("DOCKER_HOST") or _docker_says("context", "inspect", "--format", "{{.Endpoints.docker.Host}}").strip()) is not None
    except CannotTell:
        return False


def docker_moved() -> str | None:
    """Asked right before its build files go: Docker can have been pointed at another computer since."""
    return None if docker_is_here() else "Docker does not work on this computer right now, so nothing was cleared"


def _ask_docker(part: str, *args: str) -> list[dict[str, Any]]:
    if not P.real_home or not which("docker"):
        return []
    if not docker_is_here():
        raise CannotTell("Docker")
    try:
        found = [json.loads(line) for line in _docker_says("system", "df", *args, "--format", part).splitlines()]
    except ValueError as error:
        raise CannotTell("Docker") from error
    return found[0] if found and isinstance(found[0], list) else found


def docker_images() -> list[dict[str, Any]]:
    return _ask_docker("{{json .Images}}", "-v")


def _loose(row: dict[str, Any]) -> bool:
    return row["Repository"] == row["Tag"] == "<none>" and str(row["Containers"]) == "0"


def loose_images(rows: list[dict[str, Any]] | None = None) -> list[str]:
    """The ids of exactly those images. Docker's own `image prune` also takes ones that still have a name but no tag, such as an older copy of something you run."""
    return [r["ID"] for r in (docker_images() if rows is None else rows) if _loose(r) and re.fullmatch(r"(sha256:)?[0-9a-f]{12,64}", str(r.get("ID")))]


def remove_images(ids: list[str], log: Any) -> None:
    """One at a time, and only while it still has no name and nothing uses it. A name it got meanwhile means that somebody wants it."""
    if not docker_is_here():
        raise OSError("Docker does not work on this computer right now, so nothing was removed")
    kept = 0
    for image in ids:
        try:
            about = json.loads(_docker_says("image", "inspect", image))[0]
            free = not about.get("RepoTags") and not about.get("RepoDigests") and not _docker_says("ps", "-a", "-q", "--filter", f"ancestor={image}").strip()
        except (CannotTell, ValueError, IndexError):
            free = False
        if not free:
            kept += 1
            log(f"Left {image[:19]} alone: it has a name now, or something uses it")
            continue
        try:
            _docker_says("image", "rm", image)
        except CannotTell:
            kept += 1
            log(f"Docker did not remove {image[:19]}")
    if kept == len(ids):
        raise OSError("None of these images could be removed")
    log(f"Removed {len(ids) - kept} image{'s' if len(ids) - kept != 1 else ''} without a name")


def _docker() -> list[dict[str, Any]]:
    """Only nameless leftovers of builds. Images with a name, containers and data are never offered."""
    out = []
    rows = [r for r in docker_images() if _loose(r)]
    total = sum(_bytes(r["UniqueSize"]) for r in rows)
    if total > SMALL:
        out.append(_row("docker-loose", "left", f"{len(rows)} Docker image{'s' if len(rows) != 1 else ''} without a name", "Left over from building newer versions of the same image. No container uses them.", total, ids=loose_images(rows)))
    build = next((_bytes(r["Reclaimable"]) for r in _ask_docker("{{json .}}") if r["Type"] == "Build Cache"), 0)
    if build > SMALL:
        out.append(_row("docker-build", "again", "Docker build files", "Pieces kept to make the next image build faster.", build, tick=True))
    return out


def _bytes(text: str) -> int:
    found = re.match(r"([\d.]+)\s*([kMGT]?)B", text)
    return int(float(found.group(1)) * {"": 1, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12}[found.group(2)]) if found else 0


def _stuck_simulators() -> list[dict[str, Any]]:
    """Simulated phones whose iOS version is no longer installed, so they can't be started. One that can't start for another reason, or whose version a rule protects, is not among them."""
    try:
        done = subprocess.run(["/usr/bin/xcrun", "simctl", "list", "devices", "unavailable", "-j"], capture_output=True, text=True, timeout=40, stdin=subprocess.DEVNULL)
        found = json.loads(done.stdout)["devices"]
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        raise CannotTell("the phone simulators") from error
    protected = lambda runtime: guard.lock_reason(policy_name=guard.policy(f"cryptex-asset:sim-runtime-{runtime.rsplit('.', 1)[-1].lower()}", runtime, "cryptex", None))  # noqa: E731
    return [{**d, "runtime": runtime} for runtime, rows in found.items() if not protected(runtime) for d in rows
            if not d.get("isAvailable") and "runtime profile not found" in str(d.get("availabilityError")) and re.fullmatch(r"[0-9A-F-]{36}", str(d.get("udid")))]


def _simulators() -> dict[str, Any] | None:
    if not MAC or not P.real_home or not which("xcrun"):
        return None
    gone = _stuck_simulators()
    total = sum(d.get("dataPathSize") or 0 for d in gone)
    return _row("simulators", "left", f"{len(gone)} phone simulators that can’t start", "They were made for an iOS version that is no longer installed.", total, ids=[d["udid"] for d in gone]) if gone and total > SMALL else None


def remove_simulators(ids: list[str], log: Any) -> None:
    """Only the ones that were measured, and only while they still can't start."""
    try:
        still = {d["udid"]: d for d in _stuck_simulators()}
    except CannotTell as error:
        raise OSError("Xcode did not say which simulators there are, so nothing was removed") from error
    gone = [i for i in ids if i in still]
    if len(gone) < len(ids):
        log(f"Left {len(ids) - len(gone)} alone, because they are gone already or can start again")
    if not gone:
        raise OSError("None of these simulators has to go any more")
    done = subprocess.run(["/usr/bin/xcrun", "simctl", "delete", *gone], capture_output=True, text=True, timeout=600, stdin=subprocess.DEVNULL)
    if done.returncode:
        raise OSError(f"Xcode did not remove them: {(done.stderr or done.stdout).strip()[-200:]}")
    log("Removed " + ", ".join(f"{still[i].get('name')}" for i in gone))


def touched(project: Path) -> float:
    """When anything in a project was last worked on: its own files, and its last commit."""
    latest = 0.0
    unread: list[OSError] = []
    for place, folders, names in os.walk(project, onerror=unread.append):
        folders[:] = [f for f in folders if f not in _SKIP and not is_dataless(os.path.join(place, f))]          # a folder that is only in iCloud would be downloaded
        for name in names:
            if name != ".DS_Store":
                try:
                    latest = max(latest, os.lstat(os.path.join(place, name)).st_mtime)
                except OSError:
                    continue
    try:
        latest = max(latest, (project / ".git/logs/HEAD").stat().st_mtime)
    except OSError:
        pass
    return time.time() if unread else latest              # nobody can tell what is in a folder that can't be read


def idle_modules(project: str, now: float | None = None) -> Path | None:
    """The downloaded packages of a project nobody has touched for a while, when its lock file can bring back the same ones."""
    root = Path(project)
    modules = root / "node_modules"
    if not may_clear(modules) or protected_project(project) or (now or time.time()) - touched(root) <= OLD_DAYS * 86400:
        return None
    return modules if lockfiles.comes_back(root, modules) and not holds_protected(modules) else None


def protected_project(project: str) -> str | None:
    """By its folder or by where its code comes from, as on the page with project updates."""
    place = Path(project) / ".git"
    if place.is_file():                                      # a second working copy: what git knows about it is with the first one
        there = re.match(r"gitdir:\s*(.+)", read_text(place, 5000) or "")
        folder = Path(os.path.normpath(os.path.join(project, there[1].strip()))) if there else place
        place = Path(os.path.normpath(folder / (read_text(folder / "commondir", 5000) or ".").strip()))
        if not (place / "config").is_file():
            return "Nobody can tell where its code comes from"
    config = read_text(place / "config", 200_000) or ""
    return guard.lock_reason(project, *re.findall(r"(?mi)^\s*(?:push)?url\s*=\s*(\S+)", config))


def runs_from(project: str, active: list[dict[str, Any]], *, fresh: bool = True) -> bool:
    """Whether one of your servers or hooks works in this project or starts something in it, or something that is running now came from it."""
    for p in active:
        if p["kind"] not in ("mcp", "hook"):
            continue
        server, start = p.get("mcp") or {}, P.expand(p.get("cwd") or p.get("project") or "~")
        if p.get("cwd") and inside(start, project):
            return True
        for word in [str(server.get("command") or ""), *server.get("args", ())] if server else str(p.get("runs") or "").split():
            word = re.sub(r"\$\{?(CLAUDE_PROJECT_DIR|workspaceFolder)\}?", str(p.get("project") or ""), re.sub(r"\$\{?HOME\}?(?=/|$)", "~", word.replace('"', "").replace("'", "")))
            word = word.partition("=")[2] if word.startswith("-") else word
            place = P.expand(word) if word.startswith(("/", "~/")) else start / word
            if word and inside(place, project) and (word.startswith(("/", "~/")) or os.path.exists(place)):
                return True
    return in_use(re.escape(project + "/")) or worked_in(project, fresh=fresh)


def _project(project: dict[str, Any], active: list[dict[str, Any]]) -> dict[str, Any] | None:
    if project.get("archived"):
        return None
    modules = idle_modules(project["path"])
    total = size(modules) if modules else 0
    if not modules or not total or total < SMALL * 4 or runs_from(project["path"], active, fresh=False):
        return None
    last = datetime.fromtimestamp(touched(Path(project["path"])))
    return _row("project:" + project["path"], "projects", project.get("name") or modules.parent.name, f"Last worked on {last:%B %Y}. Its own files stay. Before you use it again, run npm install there (or the installer it uses).", total, paths=[P.tilde(modules)])


def _linux(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not system.LINUX or not P.real_home:
        return out
    total = size(Path("/var/cache/apt/archives")) or 0          # one folder in it belongs to the system, and du says so
    if total > SMALL:
        out.append(_row("apt", "again", "apt downloads", "Files Ubuntu already installed from. Ubuntu asks for your password.", total, tick=False))
    old = old_snaps(tools)
    total = sum(Path(f"/var/lib/snapd/snaps/{n}_{r}.snap").stat().st_size for n, r in old if Path(f"/var/lib/snapd/snaps/{n}_{r}.snap").exists())
    if total > SMALL:
        out.append(_row("snaps", "left", "Old versions of Snap apps", "Snap keeps the version before each update. Without it you can’t go back to that one. Ubuntu asks for your password.", total, ids=[f"{n} {r}" for n, r in old]))
    return out


def old_snaps(tools: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """Versions Snap keeps from before an update, but not of a part of Ubuntu itself or of an app that is protected."""
    if not which("snap"):
        return []
    text = scan_tools.output(["snap", "list", "--all"], 30)
    if text is None:
        raise CannotTell("Snap")
    kept, rows = {s["ref"] for s in tools if s.get("manager") == "snap" and s.get("lock")}, [w for line in text.splitlines()[1:] if (w := line.split()) and len(w) > 5]
    on = {w[0] for w in rows if "disabled" not in w[-1]}      # of one that is switched off as a whole, no version is an old one
    return [(w[0], w[2]) for w in rows if w[0] in on and not guard.lock_reason(w[0], policy_name=guard.policy(f"snap:{w[0]}", w[0], "application", None)) and "disabled" in w[-1] and not re.search(r"\b(base|core|os|kernel|gadget|snapd)\b", w[-1]) and w[0] not in kept and re.fullmatch(r"[a-z0-9-]+", w[0]) and w[2].isdigit()]


class Disk:
    """Measures in the background, because some folders take a minute, and remembers the answer."""

    def __init__(self, store: Any, activity: Any) -> None:
        self.store, self.activity = store, activity
        self.lock = threading.Lock()
        try:
            self.data = json.loads(self._file.read_text(encoding="utf-8"))
            if self.data["made"] != MADE:
                raise ValueError
        except (OSError, ValueError, KeyError, TypeError):
            self.data = {"when": None, "rows": []}

    @property
    def _file(self) -> Path:
        return P.state / "disk.json"

    def public(self) -> dict[str, Any]:
        use = shutil.disk_usage(P.home)
        return {**self.data, "measuring": self.lock.locked(), "free": use.free, "total": use.total}

    def measure(self) -> None:
        if not self.lock.acquire(blocking=False):
            return
        try:
            rows: list[dict[str, Any]] = []
            with ThreadPoolExecutor(5) as pool:
                jobs = [pool.submit(_cache, key) for key in CACHES] + [pool.submit(_simulators), pool.submit(_docker), pool.submit(_linux, self.store.tools), pool.submit(self._npx), pool.submit(self._undo)]
                jobs += [pool.submit(self._shown, *row) for row in SHOWN] + [pool.submit(_project, p, self.store.active) for p in list(self.store.projects.values())]
                for job in jobs:
                    try:
                        found = job.result()
                    except CannotTell:
                        continue
                    rows += found if isinstance(found, list) else [found] if found else []
            self._keep({"when": time.time(), "rows": sorted(rows, key=lambda r: -(r["size"] or 0))})
        finally:
            self.lock.release()

    def _keep(self, data: dict[str, Any]) -> None:
        self.data = data = {**data, "made": MADE}
        private_dir(P.state)
        write_private(self._file, json.dumps(data, ensure_ascii=False))

    @staticmethod
    def _shown(name: str, folder: str, about: str) -> dict[str, Any] | None:
        path = P.expand(folder)
        total = size(path) if path.is_dir() else 0
        return _row("shown:" + folder, "shown", name, about, total, paths=[P.tilde(path)]) if total is None or total > SMALL * 10 else None

    def _npx(self) -> dict[str, Any] | None:
        from .managers import npx_downloads
        rows = [d for d in npx_downloads() if not d["lock"]]
        total = sum(d["size"] for d in rows)
        return _row("npx", "again", "Copies kept by npx", f"{len(rows)} tools that ran without being installed, such as MCP servers. Each is downloaded again when it is next needed.", total, tick=True, ids=[d["id"] for d in rows]) if total > SMALL else None

    def _undo(self) -> dict[str, Any] | None:
        rows = self.old_undo()
        total = sum(self.activity.kept(i) for i in rows)
        return _row("undo", "left", f"Undo copies older than {KEPT_DAYS} days", f"What the panel kept from {len(rows)} earlier changes. After this, those changes can’t be undone.", total, ids=rows) if total > SMALL else None

    def old_undo(self) -> list[str]:
        limit = f"{datetime.fromtimestamp(time.time() - KEPT_DAYS * 86400):%Y%m%dT%H%M%S}"
        return [f.name for f in P.backups.glob("*T*-*") if f.name < limit and re.fullmatch(r"[0-9T-]+-[0-9a-f]{6}", f.name) and self.activity.kept(f.name)] if P.backups.is_dir() else []

    def find(self, ids: list[str]) -> list[dict[str, Any]]:
        return [r for r in self.data["rows"] if r["id"] in ids and r["group"] != "shown"]

    def after(self, before: list[dict[str, Any]]) -> str:
        """Measure those places again, and say how much is gone."""
        freed, unsure = 0, []
        with self.lock:
            rows = {r["id"]: r for r in self.data["rows"]}
            for old in before:
                id_ = old["id"]
                try:
                    if id_ in CACHES:
                        now = _cache(id_)
                    elif id_.startswith("project:"):
                        now = None if not Path(id_[8:], "node_modules").exists() else old
                    else:
                        now = {"npx": self._npx, "undo": self._undo, "simulators": _simulators}.get(id_, lambda i=id_: next((r for r in [*(_docker() if i.startswith("docker") else _linux(self.store.tools))] if r["id"] == i), None))()
                except CannotTell:                        # what it takes up now is not known, so nothing is claimed about it
                    unsure.append(old["name"])
                    rows.pop(id_, None)
                    continue
                freed += max(0, (old["size"] or 0) - ((now or {}).get("size") or 0))
                rows.pop(id_, None)
                if now:
                    rows[id_] = now
            self._keep({**self.data, "rows": sorted(rows.values(), key=lambda r: -(r["size"] or 0))})
        return (f"Freed about {human(freed)}" if freed > 1_000_000 else "There was hardly anything to free" if not unsure else "Nothing could be measured") + (f". {', '.join(unsure)} could not be measured again" if unsure else "")


def human(n: int) -> str:
    return f"{n / 1e9:.1f} GB" if n >= 1e9 else f"{round(n / 1e6)} MB" if n >= 1e6 else f"{max(1, round(n / 1e3))} KB"


def clear(path: str, whole: bool = False, busy: str | None = None, active: list[dict[str, Any]] | None = None) -> None:
    """Empty a folder, or take it away as a whole. Checked again here, because time has passed since the steps were shown."""
    if not may_clear(path):
        raise OSError(f"{P.tilde(path)} is not a folder the panel clears")
    if word := holds_protected(Path(path)):
        raise OSError(f"{P.tilde(path)} holds parts of {word}, so it was left alone")
    if whole:
        project = str(Path(path).parent)
        if idle_modules(project) is None or runs_from(project, active or []):
            raise OSError(f"{P.tilde(project)} is being worked on again, or something uses it, so its packages were left alone. Measure again")
    elif in_use(busy):
        raise OSError(f"Something started using {P.tilde(path)} since the steps were shown, so it was left alone")
    if whole and not os.access(Path(path).parent, os.W_OK):
        raise OSError(f"{P.tilde(Path(path).parent)} is read-only, so nothing was deleted")
    for child in [Path(path)] if whole else list(Path(path).iterdir()):
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child, **{_ONERROR: partial(_unlock, path)})  # type: ignore[arg-type]
        else:
            child.unlink(missing_ok=True)


_ONERROR = "onexc" if sys.version_info >= (3, 12) else "onerror"


def _unlock(root: str, work: Any, path: str, error: Any) -> None:
    """Some tools make their downloads read-only. Only folders get other permissions, and only inside what is being cleared: a file can also have a name somewhere else, and it is one and the same there."""
    if inside(os.path.dirname(path), root):
        os.chmod(os.path.dirname(path), 0o700)
    if os.path.isdir(path) and not os.path.islink(path):
        os.chmod(path, 0o700)
    if work is os.scandir or work is os.listdir or getattr(work, "__name__", "") in ("open", "scandir", "listdir"):          # it could not look inside, so all of it is still there
        shutil.rmtree(path)
    else:
        work(path)
