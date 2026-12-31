"""The panel updates itself from its own page on GitHub. That needs no account. When the page is not public, GitHub's own tool (gh) asks with the
sign-in that tool already has.

An update counts as genuine when GitHub's record of the release and the downloaded file have the same SHA-256 fingerprint, the release
is part of the project's main branch, and every file inside matches the list that came with it. It then has to start and answer on a
copy of this computer's data before the panel switches to it. The version in use now stays where it is.
"""

from __future__ import annotations

import hashlib
import importlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import pkgutil
import plistlib
import re
import secrets
import shutil
import subprocess
from tempfile import TemporaryDirectory
import threading
import time
from typing import Any, Callable
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import zipfile

from . import __version__, local, scan_tools, system, versions
from .apps import which
from .paths import BASE, PACKAGED, P, app_bundle, private_dir, write_private

REPO = "CC-Project-Trackers/control-panel"          # only the program; the inventory of the Mac it is written on is not in there
MAX_FILE, MAX_TOTAL, MAX_COUNT = 20_000_000, 60_000_000, 500
AGAIN = 20 * 3600                                        # looks at most about once a day by itself
Log = Callable[[str], None]
_looking = threading.Lock()


class UpdateError(Exception):
    """Why the update was not done, in plain words."""


# ------------------------------------------------------------------ looking
def _file() -> Path:
    return P.state / "self.json"


def last() -> dict[str, Any]:
    try:
        data = json.loads(_file().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _keep(data: dict[str, Any]) -> dict[str, Any]:
    private_dir(P.state)
    write_private(_file(), json.dumps(data, ensure_ascii=False))
    return data


def _gh(*args: str, timeout: int = 60, cwd: str | None = None) -> subprocess.CompletedProcess[str]:
    program = which("gh")
    if not program:
        raise UpdateError("gh")
    # The real home folder, because that is where gh keeps its sign-in.
    env = {**scan_tools.env(), "HOME": str(Path.home()), "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1", "GH_PAGER": "cat"}
    return subprocess.run([program, *args], capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, env=env, cwd=cwd)


def _web(address: str, limit: int, timeout: int = 30) -> bytes:
    """What anybody can get, without saying who asks."""
    with urlopen(Request(address, headers={"User-Agent": "control-panel", "Accept": "application/vnd.github+json" if address.startswith("https://api.") else "*/*"}), timeout=timeout) as reply:
        return reply.read(limit + 1)


def _api(path: str) -> Any:
    """An answer from GitHub. Without an account first; a page that is not public says that it is not there, and then gh asks."""
    try:
        return json.loads(_web(f"https://api.github.com/{path}", MAX_TOTAL))
    except HTTPError as error:
        hidden = error.code in (401, 404)
    except (OSError, ValueError):                            # gh can get through where this can't, such as behind a company's own certificate
        hidden = False
    try:
        done = _gh("api", path)
    except UpdateError:
        raise UpdateError("gh" if hidden else "offline") from None
    except (OSError, subprocess.SubprocessError) as error:
        raise UpdateError("offline") from error
    if done.returncode:
        said = done.stderr
        raise UpdateError("offline" if not hidden else "sign-in" if "gh auth login" in said or "401" in said else "access" if "404" in said or "403" in said else "offline")
    try:
        return json.loads(done.stdout)
    except ValueError as error:
        raise UpdateError("offline") from error


def _release() -> dict[str, Any]:
    """What GitHub has on record about the newest release: its version, notes, and the code file with its fingerprint."""
    data = _api(f"repos/{REPO}/releases/latest")
    try:
        version = re.fullmatch(r"v(\d+\.\d+\.\d+)", data["tag_name"])
        if not version or data.get("draft") or data.get("prerelease"):
            return {}
        file = next((a for a in data["assets"] if a["name"] == f"control-panel-{version.group(1)}.zip"), None)
        sha = re.fullmatch(r"sha256:([0-9a-f]{64})", str((file or {}).get("digest")))
        return {"latest": version.group(1), "notes": str(data.get("body") or "")[:4000], "sha": sha.group(1) if sha else None, "size": (file or {}).get("size")}
    except (ValueError, KeyError, TypeError) as error:
        raise UpdateError("offline") from error


def look(force: bool = False) -> dict[str, Any]:
    """Ask GitHub whether there is a newer version, and remember the answer."""
    with _looking:
        known = last()
        if not force and time.time() - known.get("checked", 0) < AGAIN:
            return known
        try:
            return _keep({"checked": time.time(), "problem": None, **_release()})
        except UpdateError as error:
            return _keep({**known, "checked": time.time(), "problem": str(error)})


def public() -> dict[str, Any]:
    """For the page: is there something newer, and did an earlier update go wrong?"""
    known, state = last(), versions.read()
    latest = known.get("latest")
    ready = bool(latest and known.get("sha") and versions.order(latest) > versions.order(__version__) and latest not in state.get("bad", []))
    return {"version": __version__, "latest": latest if ready else None, "notes": known.get("notes") if ready else None, "checked": known.get("checked"),
            "problem": known.get("problem"), "wentBack": state.get("went_back")}


def forget_problem() -> None:
    versions.write({k: v for k, v in versions.read().items() if k != "went_back"})


# ------------------------------------------------------------------ signing in to GitHub (Ubuntu mostly; a Mac often is already)
class SignIn:
    """Runs GitHub's own sign-in. It shows a code, and the person types it on github.com. The panel never sees a password or key."""

    def __init__(self) -> None:
        self.process: subprocess.Popen[str] | None = None
        self.code: str | None = None
        self.state = "idle"

    def start(self) -> None:
        program = which("gh")
        if not program:
            raise UpdateError("gh")
        if self.process and self.process.poll() is None:
            return
        self.code, self.state = None, "starting"
        env = {**scan_tools.env(), "HOME": str(Path.home()), "GH_PROMPT_DISABLED": "1", "BROWSER": "true"}          # the page opens the address itself
        self.process = subprocess.Popen([program, "auth", "login", "--hostname", "github.com", "--git-protocol", "https", "--web"], stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, start_new_session=True)
        threading.Thread(target=self._read, args=(self.process,), daemon=True).start()

    def _read(self, process: subprocess.Popen[str]) -> None:
        assert process.stdout
        for line in process.stdout:
            if found := re.search(r"\b([0-9A-Z]{4}-[0-9A-Z]{4})\b", line):
                self.code, self.state = found.group(1), "waiting"
        self.state = "done" if process.wait() == 0 else "failed"
        self.code = None

    def stop(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.terminate()


# ------------------------------------------------------------------ getting and checking it
def _part(path: str, name: str) -> str:
    try:
        return str(_api(path).get(name))
    except (UpdateError, AttributeError):
        return ""


def _file_of(version: str) -> bytes:
    name = f"control-panel-{version}.zip"
    try:
        return _web(f"https://github.com/{REPO}/releases/download/v{version}/{name}", MAX_FILE, 300)
    except OSError:                                          # not public, or out of reach without gh
        pass
    with TemporaryDirectory() as tmp:
        try:
            done, file = _gh("release", "download", f"v{version}", "--repo", REPO, "--pattern", name, "--dir", tmp, timeout=300), Path(tmp) / name
            if not done.returncode and file.is_file():
                with file.open("rb") as handle:
                    return handle.read(MAX_FILE + 1)
        except (OSError, UpdateError, subprocess.SubprocessError):
            pass
    raise UpdateError("The download did not finish. Check your internet connection and try again")


def download(version: str, sha: str, log: Log) -> bytes:
    now = _release()                                    # asked again, so an old answer can't be used for a file that was changed since
    if now.get("latest") != version or now.get("sha") != sha:
        raise UpdateError("The release on GitHub has changed since you looked. Check for updates again")
    commit = _part(f"repos/{REPO}/commits/v{version}", "sha")
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or _part(f"repos/{REPO}/compare/{commit}...main", "status") not in ("ahead", "identical"):
        raise UpdateError("This release is not part of the project’s main code, so it was not used")
    data = _file_of(version)
    if len(data) > MAX_FILE:
        raise UpdateError("The download is far bigger than it should be, so it was not used")
    log(f"Downloaded version {version} ({len(data) // 1024} KB)")
    try:
        answer = _api(f"repos/{REPO}/git/trees/{commit}?recursive=1")
        listed = {} if answer.get("truncated") else {row["path"]: row["sha"] for row in answer["tree"] if row["type"] == "blob" and row["mode"] != "120000"}
    except (UpdateError, KeyError, TypeError, AttributeError):
        listed = {}
    if not listed:
        raise UpdateError("GitHub did not say which code belongs to this release, so it was not used. Try again later")
    same_code(data, listed)
    log("Every file in it is the same as in the project’s main code")
    return data


def same_code(data: bytes, listed: dict[str, str]) -> None:
    """The file is made by hand from the code, so it could hold something that was never on GitHub. `listed` is git's own fingerprint of every file there."""
    from .shipped import wanted                              # not from `app`: most of that stays out of the Ubuntu installer
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as pack:
            for row in pack.infolist():
                if row.filename == "release.json":
                    continue
                if row.file_size > MAX_TOTAL:
                    raise UpdateError("The update is far bigger than it should be, so it was not used")
                body = pack.read(row)
                if row.filename == "inventory/__init__.py" and not body:
                    continue                                 # an empty one takes its place
                if hashlib.sha1(b"blob %d\0" % len(body) + body, usedforsecurity=False).hexdigest() != listed.get(row.filename):
                    raise UpdateError(f"One of the files in the update is not the one in the project’s main code ({row.filename[:80]}), so it was not used")
            if lacks := sorted({name for name in listed if wanted(name)} - set(pack.namelist())):          # a rule that is left out would not be noticed otherwise
                raise UpdateError(f"The update is not complete: {lacks[0][:80]} is missing, so it was not used")
    except (zipfile.BadZipFile, RuntimeError) as error:
        raise UpdateError("The update file is damaged, so it was not used") from error


def unpack(data: bytes, version: str, sha: str, target: Path, log: Log) -> None:
    """Check the file against its fingerprint, and every file in it against its own list, before writing any of them."""
    if hashlib.sha256(data).hexdigest() != sha:
        raise UpdateError("The file does not match the fingerprint on record, so it was not used")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as pack:
            rows = pack.infolist()
            if len(rows) > MAX_COUNT or sum(r.file_size for r in rows) > MAX_TOTAL:
                raise UpdateError("The update is far bigger than it should be, so it was not used")
            files = {r.filename: pack.read(r) for r in rows}
        about = json.loads(files.pop("release.json"))
        listed = about["files"]
    except (zipfile.BadZipFile, KeyError, ValueError, TypeError) as error:
        raise UpdateError("The update file is damaged, so it was not used") from error
    if about.get("name") != "control-panel" or about.get("version") != version or files.keys() != listed.keys():
        raise UpdateError("The update file is not what it says it is, so it was not used")
    for name, body in files.items():
        parts = PurePosixPath(name).parts
        if not parts or parts[0] not in ("control_panel", "inventory") or ".." in parts or "\\" in name or name.startswith("/") or hashlib.sha256(body).hexdigest() != listed[name]:
            raise UpdateError(f"One of the files in the update does not match its list ({name[:80]}), so it was not used")
    if f'__version__ = "{version}"'.encode() not in files.get("control_panel/__init__.py", b""):
        raise UpdateError("The update file is not what it says it is, so it was not used")
    for name, body in {**files, "release.json": json.dumps(about).encode()}.items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    log(f"It is genuine: its fingerprint is the one GitHub has on record, and all {len(files)} files match")


def _run(place: Path, *args: str, home: str | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "CONTROL_PANEL_BASE": str(BASE)}
    if home:
        env["CONTROL_PANEL_HOME"] = home
    return subprocess.run(versions.command(place, *args), capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, env=env, cwd=place)


def try_out(place: Path, version: str, log: Log) -> None:
    """Start the new copy once, on a throwaway home folder with a copy of what the panel remembers."""
    with TemporaryDirectory() as tmp:
        state = Path(tmp).resolve() / system.STATE
        state.mkdir(parents=True)
        for name in ("snapshot.json", "changes.json", "setups.json", "keep.json", "checkup.json", "self.json"):
            try:
                text = (P.state / name).read_text(encoding="utf-8")
                if name == "snapshot.json":
                    text = json.dumps({**json.loads(text), "home": str(Path(tmp).resolve())})
                (state / name).write_text(text, encoding="utf-8")
            except (OSError, ValueError):
                continue
        try:
            done = _run(place, "--self-test", home=tmp)
        except subprocess.TimeoutExpired as error:
            raise UpdateError("The new version did not answer when it was tried out, so the panel stays as it is") from error
    if done.returncode or done.stdout.strip().splitlines()[-1:] != [f"ok {version}"]:
        said = (done.stderr or done.stdout).strip().splitlines()[-1:]
        raise UpdateError("The new version did not start properly when it was tried out, so the panel stays as it is" + (f" ({said[0][:200]})" if said else ""))
    log("Tried it out on a copy of your data: it starts and answers")


def install(version: str, sha: str, log: Log, data: bytes | None = None) -> str:
    """Download, check, try out and switch. Gives back the version to undo to."""
    data = download(version, sha, log) if data is None else data
    root = private_dir(versions.home())
    fresh = root / f".new-{secrets.token_hex(4)}"
    try:
        unpack(data, version, sha, fresh, log)
        try_out(fresh, version, log)
        place = versions.folder(version)
        if place.exists():
            shutil.rmtree(place)
        fresh.rename(place)
    finally:
        shutil.rmtree(fresh, ignore_errors=True)
    versions.switch(version)
    log(f"Version {version} is ready. The panel starts it when it restarts")
    _window(place, log)
    return __version__


def go_back(version: str, log: Log) -> str:
    """Back to a version that is still here. Gives back the one it leaves."""
    own = came_with()
    if own and versions.order(version) < versions.order(own):    # the newer one of the two always starts
        raise UpdateError(f"The copy in {P.tilde(BASE)} is version {own} by now, which is newer than {version} and starts instead. To go back, that folder has to go back to {version} first")
    if versions.usable(version) and version != own:
        versions.switch(version)
        _window(versions.folder(version), log)
    elif own == version:
        versions.switch(None)
        _window(BASE, log)
    else:
        raise UpdateError(f"Version {version} is no longer on this {system.COMPUTER}")
    log(f"The panel uses version {version} again when it restarts")
    return __version__


def came_with() -> str | None:
    try:
        found = re.search(r'__version__ = "([\d.]+)"', (BASE / "control_panel/__init__.py").read_text(encoding="utf-8"))
        return found.group(1) if found else None
    except OSError:
        return None


# ------------------------------------------------------------------ the Mac app around the page
def window_source(place: Path) -> str | None:
    from .app import build                               # not in the Ubuntu package, which has no use for it
    try:
        return build.source(place / "control_panel/app")
    except OSError:
        return None


def _window(place: Path, log: Log) -> None:
    """The Mac app itself is only made again when its own code is different; the app then reopens by itself."""
    if system.LINUX:
        return
    info = app_bundle() / "Contents/Info.plist"
    try:
        made = plistlib.loads(info.read_bytes()).get("PanelSource")
    except (OSError, ValueError, plistlib.InvalidFileException):
        return                                           # the app was never made here
    if made == window_source(place):
        return
    if PACKAGED:                                         # it was made elsewhere, with a Python of its own, and can't be made here
        log(f"The app around the panel has a newer version too. The panel works with the one you have. To get it, download Mac Control Panel again from github.com/{REPO}/releases")
        return
    if not shutil.which("swiftc"):
        log("The app window stays as it was, because making it needs Apple’s command line tools")
        return
    try:
        done = _run(place, "--make-app", timeout=300)
    except subprocess.TimeoutExpired:
        done = None
    log("Made the app window again, because its own code changed too" if done and done.returncode == 0 else "The app window could not be made again, so it stays as it was. The panel works with it")


# ------------------------------------------------------------------ what a new copy does when it is tried out
def self_test() -> int:
    from .server import FILES, Panel
    package = importlib.import_module(__package__)
    for module in pkgutil.iter_modules(package.__path__):
        if module.name not in ("__main__", "tests", "app", "macapps" if system.LINUX else "linuxapps"):
            importlib.import_module(f"{__package__}.{module.name}")
    panel = Panel(0)
    threading.Thread(target=panel.server.serve_forever, daemon=True).start()

    def get(path: str) -> bytes:
        with urlopen(Request(f"http://127.0.0.1:{panel.port}{path}", headers={"X-Panel-Key": panel.key}), timeout=20) as reply:
            return reply.read()
    try:
        pages = {path: get(path) for path in FILES}
        fine = f'RELEASE = "{__version__}"'.encode() in pages["/app.js"] and json.loads(get("/api/ping"))["version"] == __version__
        fine = fine and local.who(panel.port) == __version__ and isinstance(json.loads(get("/api/snapshot"))["items"], list) and isinstance(json.loads(get("/api/activity")), list)
    except (OSError, HTTPError, ValueError, KeyError) as error:
        print(f"{type(error).__name__}: {error}")
        return 1
    finally:
        panel.server.shutdown()
    print(f"ok {__version__}" if fine else "The page and the program do not match")
    return 0 if fine else 1
