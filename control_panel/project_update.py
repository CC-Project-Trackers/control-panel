"""Update the packages of one project on a copy of it, and keep the result only when the project still works.

The copy is made from the last commit and lives in the panel's own folder. The project's tests run there twice, before and after, so that
something that was broken already is not blamed on the update. The second time it is a new copy, so nothing the project's own code left in
the first one counts, and what is kept are the package files as they were before any test could touch them. What comes out is one commit on a new branch: the open branch, the files in
the project and anything not committed yet stay as they are. Putting that branch in is a step of its own, and can be undone.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import date
from functools import partial
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import threading
import time
import tomllib
from typing import Any, Callable

from . import diskspace, lockfiles, projects, scan_tools, system
from .apps import which
from .paths import P, Busy, inside, only_one, private_dir, read_text
from .redact import MASK, hide_words
from .updates import version_key

Log = Callable[[str], None]
TOOL = {"npm": "npm", "pnpm": "pnpm", "bun": "bun", "uv": "uv", "cargo": "cargo", "go": "go", "requirements": "uv"}
WAIT_DAYS = 3                                            # bad versions are usually found and withdrawn within days
LIMIT = 900                                              # seconds for one command
NAME = re.compile(r"^(@[\w.~-]+/)?[\w.~/-]+$")
LISTS = {"npm": ("package-lock.json", "npm-shrinkwrap.json"), "pnpm": ("pnpm-lock.yaml",), "bun": ("bun.lock",), "uv": ("uv.lock",), "cargo": ("Cargo.lock",), "go": ("go.mod", "go.sum")}


class UpdateFailed(Exception):
    """Why it did not work, in plain words. The project is as it was."""


class Stopped(UpdateFailed):
    pass


def cannot(project: dict[str, Any], part: dict[str, Any]) -> str | None:
    """Why the panel can only look at this part."""
    if reason := project["lock"] or diskspace.protected_project(project["path"]):
        return reason
    if not project["git"]:
        return "It is not in git, so there is no safe place to keep the new versions next to the old ones"
    if project["closed"]:
        return "Its git settings start other programs, so the panel only looks at it from the outside"
    if not project["head"] or not project["branch"]:
        return "It has no branch open right now"
    if part["kind"] == "loose":
        return "It has no lock file, so its versions are not written down: every new install takes the newest that fits"
    if part["made"]:
        return "Another tool writes this file, so a change here would be lost the next time that runs"
    if part["kind"] not in TOOL:
        return f"The panel can check {part['label']} projects, but not update them yet"
    if bad := next((r["name"] for p in [part, *project["parts"]] for r in p["risks"] if r["level"] == "malware"), None):          # in any part: one list of packages can bring in another
        return f"{bad} is known to be harmful. Installing or testing this project could start it, so the panel leaves it alone. Ask Claude Code to take {bad} out without installing anything first"
    if not which(TOOL[part["kind"]]):
        return f"{TOOL[part['kind']]} is not on this {system.COMPUTER}"
    return None


def wanted(part: dict[str, Any], mode: str) -> list[str]:
    """The packages an update is for, by name. They are only the reason to do it: what really moves is up to the project's own rules."""
    if mode == "fixes":
        return sorted({r["name"] for r in part["risks"] if r["small"] and NAME.match(r["name"]) and (part["kind"] not in ("bun", "requirements") or r["direct"])})
    return sorted({o["name"] for o in part["outdated"] if o["small"] and NAME.match(o["name"])} | set(wanted(part, "fixes")))


# ------------------------------------------------------------------ a fence around the project's own code
CACHES = {"npm": [".npm"], "bun": [".bun/install/cache"], "uv": [".cache/uv", ".local/share/uv"], "cargo": [".cargo/registry", ".cargo/git"], "go": ["go/pkg"],
          "pnpm": [".cache/pnpm", ".local/share/pnpm", ".local/state/pnpm"] if system.LINUX else ["Library/Caches/pnpm", "Library/pnpm", ".local/state/pnpm"]}


def _caches(tool: str) -> list[Path]:
    """Where a package tool keeps its downloads. An install may write there; tests may not."""
    found = [P.expand(p) for p in CACHES.get(tool, [])]
    for folder in found:
        folder.mkdir(parents=True, exist_ok=True)
    return found


# Where languages and their packages are in a home folder. Tests can read these and nothing else in it: any other place could hold a sign-in.
TOOLS = (".local/bin", ".local/lib", ".local/share/uv/python", ".local/share/mise", ".local/share/fnm", ".local/share/pnpm", "Library/pnpm", "Library/Application Support/fnm", ".nvm/versions", ".fnm", ".volta/bin", ".volta/tools", ".nodenv", ".asdf", ".pyenv", ".rbenv", ".bun/bin", ".deno/bin",
         ".cargo/bin", ".cargo/registry", ".cargo/git", ".rustup", "go/pkg", "go/bin", "sdk", ".sdkman/candidates", "miniconda3", "anaconda3", "miniforge3")
SERVICES = (1433, 1521, 2375, 2376, 3306, 5432, 5433, 5672, 6379, 6443, 8123, 9000, 9042, 9200, 11211, 11434, 27017)          # databases and such, which could start while the tests run


def _private() -> list[Path]:
    return [P.expand(p) for p in (".cargo/credentials", ".cargo/credentials.toml", ".pypirc", ".pgpass", ".my.cnf", ".vault-token", ".terraform.d", ".m2/settings.xml", ".gradle/gradle.properties", ".password-store", ".config/hub", ".config/rclone", ".mozilla", "Library/Application Support/Google", "Library/Application Support/Firefox", "Library/Cookies", ".ssh", ".aws", ".azure", ".gnupg", ".kube", ".docker", ".config/gcloud", ".config/gh", ".git-credentials", ".local/share/keyrings", "Library/Keychains",
                                      ".claude", ".claude.json", ".codex", ".cursor", ".gemini", ".grok", ".copilot", ".config/opencode", ".local/share/opencode", ".config/op")]          # the AI apps keep keys in their settings


def fence_kind() -> str | None:
    """What this computer has to keep a program inside one folder."""
    if not system.LINUX:
        return "mac" if os.access("/usr/bin/sandbox-exec", os.X_OK) else None
    program = shutil.which("bwrap")
    if program:
        try:
            if subprocess.run([program, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--unshare-pid", "--unshare-net", "true"], capture_output=True, timeout=15, stdin=subprocess.DEVNULL).returncode == 0:
                return "linux"
        except (OSError, subprocess.SubprocessError):
            pass
    return None


def _busy_ports() -> list[str]:
    """What already listens on this Mac, such as databases, also of other accounts. Tests must not reach them.
    Found by asking for each number whether it is free, which connects to nothing."""
    used = set()
    for port in range(1, 65536):
        with socket.socket(socket.AF_INET6) as probe:
            try:
                probe.bind(("::", port))
            except OSError:
                used.add(port)
    if len(used) > 20_000:
        raise UpdateFailed("The panel could not see which programs listen on this Mac, so it can’t keep the project’s tests away from them. Your project is as it was")
    return [str(n) for n in sorted({*used, *SERVICES})]


def fence(kind: str | None, work: Path, *, tests: bool, tool: str = "") -> list[str]:
    """What goes in front of a command. The project's code can only write in the copy. While testing it has no network, and sees nothing of the home folder but the languages in it."""
    home, tools = os.path.realpath(P.home), [os.path.realpath(p) for t in TOOLS if (p := P.expand(t)).exists()] if tests else []
    own, caches, private = os.path.realpath(work), [] if tests else _caches(tool), [p for p in [*_private(), *([P.expand(".npmrc"), P.expand(".netrc")] if tests else [])] if p.exists()]
    if kind == "mac":
        words = json.dumps
        rules = ["(version 1)", "(allow default)", "(deny file-write*)", f"(allow file-write* (subpath {words(own)}) (literal \"/dev/null\") (literal \"/dev/zero\") (regex #\"^/dev/(tty|fd/|ptmx|dtracehelper)\")" + "".join(f" (subpath {words(os.path.realpath(p))})" for p in caches) + (' (regex #"^/private/tmp/pnpm-[a-z-]+-locks-[0-9]+")' if tool == "pnpm" and not tests else "") + ")",      # pnpm keeps its locks there, wherever it is told to put things
                 f"(deny file-read* (subpath {words(os.path.realpath(P.state))})" + "".join(f" (subpath {words(os.path.realpath(p))})" for p in private) + ")", *([f'(deny file-read* (subpath {words(home)}) (subpath "/Volumes"))', f"(allow file-read-metadata (subpath {words(home)}))", *(f"(allow file-read* (subpath {words(t)}))" for t in tools)] if tests else []),
                 f"(allow file-read* (subpath {words(own)}))", f"(allow file-read-metadata (subpath {words(os.path.realpath(P.state))}))",
                 # Asking another program to do it instead, or the Keychain for a key.
                 "(deny appleevent-send)", "(deny lsopen)", "(deny job-creation)", '(deny mach-lookup (global-name "com.apple.SecurityServer") (global-name "com.apple.securityd.xpc") (global-name "com.apple.coreservices.launchservicesd") (global-name "com.apple.coreservices.quarantine-resolver") (global-name-regex #"^com\\.apple\\.lsd\\."))',
                 '(deny process-exec (literal "/bin/launchctl") (literal "/usr/bin/security") (literal "/usr/bin/open") (literal "/usr/bin/osascript") (literal "/usr/bin/crontab") (literal "/usr/bin/at"))']
        if tests:
            rules += ["(deny network*)", '(allow network-bind network-inbound (local ip "localhost:*"))', '(allow network-outbound (remote ip "localhost:*"))', f"(allow network* (subpath {words(own)}))"] + [f'(deny network-outbound (remote ip "localhost:{p}"))' for p in _busy_ports()]
        return ["/usr/bin/sandbox-exec", "-p", "\n".join(rules)]
    if kind == "linux":
        argv = [shutil.which("bwrap") or "bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", "/run/user", "--unshare-pid", "--die-with-parent", "--new-session"]
        if tests:                                            # without a network namespace of the computer itself, and without the sockets of its services, such as Docker
            argv += ["--unshare-net", "--unshare-ipc", *(x for p in ("/run", "/mnt", "/media", "/srv", "/var/tmp") if os.path.isdir(p) and not os.path.islink(p) for x in ("--tmpfs", p)), "--tmpfs", home]
            for t in tools:
                argv += ["--ro-bind", t, t]
        for p in caches:
            argv += ["--bind", os.path.realpath(p), os.path.realpath(p)]
        for p in [] if tests else [*private, P.state]:
            real = os.path.realpath(p)
            argv += ["--tmpfs", real] if os.path.isdir(real) else ["--ro-bind", "/dev/null", real]
        return [*argv, "--bind", own, own]
    return []


_WHERE_FROM = re.compile(r"(?i)(npm_config_(registry|userconfig|@.+:registry)|UV_((DEFAULT_)?INDEX(_URL)?|EXTRA_INDEX_URL|FIND_LINKS|NO_INDEX)|GO(PRIVATE|NOPROXY|NOSUMDB|SUMDB|PROXY|INSECURE))$")          # without these a private package would be asked for in public


class Workshop:
    """The copy, and running things in it."""

    def __init__(self, stop: threading.Event, log: Log, *, fenced: bool = False) -> None:
        """`fenced` says that the person was told the tests run behind a fence. Then they never run without one."""
        self.stop, self.kind, self.keys = stop, fence_kind(), set()          # type: ignore[var-annotated]
        self.log: Log = lambda text: log(self.clean(text))
        if fenced and not self.kind:
            raise UpdateFailed("The fence around the project’s own code could not be set up this time, so nothing was started. Your project is as it was")
        self.folder: Path | None = None
        self.own = private_dir(private_dir(P.state / "workshop") / f"{secrets.token_hex(6)}-own")          # next to it: the project's code can't get here
        self.renew()

    def renew(self) -> None:
        """A new folder with a new name. Everything the project's code could write in goes, because a tool also reads settings in the folders above the one it works in."""
        if self.folder:
            _end_left_behind(self.folder)
            self._away(self.folder)
        self.folder = private_dir(P.state / "workshop" / secrets.token_hex(6))
        self.files, self.home, self.tmp, self.cargo = (self.folder / n for n in ("files", "home", "tmp", "cargo"))
        for place in (self.files, self.home, self.tmp, self.cargo):
            private_dir(place)
        for name in ("registry", "git"):                         # Cargo keeps other things next to its downloads, and those stay in the workshop
            (self.cargo / name).symlink_to(P.expand(f".cargo/{name}"))
        settings = read_text(P.expand(".cargo/config.toml"), 200_000)
        if settings:
            (self.cargo / "config.toml").write_text("".join(line for line in settings.splitlines(True) if not re.search(r"(?i)token|secret|password", line)), encoding="utf-8")

    def fill(self, root: str, head: str, name: str) -> None:
        """A new copy of the project as it was last committed."""
        self.renew()
        index = self.own / "index"
        _git(root, "read-tree", head, index=index)
        _git(root, "checkout-index", "-a", "-q", f"--prefix={self.files}/", index=index)
        for argv in (["init", "-q", "--template="], ["add", "-A", "-f"], ["-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "Copy"]):      # some tests expect to be in a repository
            _git(self.files, *argv)
        for file in self.files.rglob(".env*"):                   # keys of the project itself, which its tests could print
            self.keys |= {v for line in (read_text(file, 200_000) or "").splitlines() if (m := re.match(r"""\s*(?:export\s+)?\w*(?:KEY|TOKEN|SECRET|PASS|PWD|AUTH|URL|DSN)\w*\s*=\s*["']?([^"'\s#]+)""", line, re.I)) and len(v := m[1]) > 3 and not v.lower().startswith(("true", "false", "http://localhost"))}
        self.log(f"Made a copy of {name} as it was last committed")

    def path(self, name: str) -> Path:
        """Where a package file of the copy is. Never through a link: the project's code can put one there that leads out of the copy."""
        path = self.files / name
        if os.path.realpath(path) != os.path.join(os.path.realpath(self.files), os.path.normpath(name)):
            raise UpdateFailed(f"{name} is a link, or the project’s own code replaced it with one, so the panel stopped. Your project is as it was")
        return path

    def clean(self, text: str) -> str:
        """What a project prints ends up on the page and in Activity, so its keys go first."""
        for key in sorted(self.keys, key=len, reverse=True):
            text = text.replace(key, MASK)
        return "\n".join(hide_words(line) for line in text.split("\n"))

    def _away(self, folder: Path) -> None:
        if folder.is_symlink() or folder.is_file():
            folder.unlink()
        elif folder.is_dir():
            shutil.rmtree(folder, **{diskspace._ONERROR: partial(diskspace._unlock, str(folder))})  # type: ignore[arg-type]

    def close(self) -> None:
        if self.folder:
            _end_left_behind(self.folder)
            self._away(self.folder)
        self._away(self.own)

    def env(self, tests: bool) -> dict[str, str]:
        """Only what a tool needs to start. Keys that happen to be set for the panel don't reach the project's code."""
        now = scan_tools.env()
        kept = {k: v for k, v in now.items() if k in ("PATH", "LANG", "USER", "LOGNAME", "SHELL", "HOMEBREW_NO_AUTO_UPDATE") or k.startswith("LC_") or not tests and _WHERE_FROM.match(k)}
        real = P.home
        return {**kept, "HOME": str(self.home if tests else real), "TMPDIR": str(self.tmp), "CI": "1", "NO_COLOR": "1", "TERM": "dumb", "DO_NOT_TRACK": "1", "NEXT_TELEMETRY_DISABLED": "1", "npm_config_update_notifier": "false", "npm_config_fund": "false", "npm_config_audit": "false",
                "PNPM_CONFIG_MINIMUM_RELEASE_AGE": str(WAIT_DAYS * 1440), "PNPM_CONFIG_MANAGE_PACKAGE_MANAGER_VERSIONS": "false", "PNPM_CONFIG_STORE_DIR": str(self.folder / "pnpm/store"), "XDG_STATE_HOME": str(self.folder / "pnpm/state"), "UV_LINK_MODE": "copy", "UV_NO_PROGRESS": "1", "UV_NO_BUILD": "1", "PNPM_CONFIG_IGNORE_PNPMFILE": "true", "npm_config_git": "git",          # nothing the project says itself is started while its packages are put in
                "UV_CACHE_DIR": str(real / ".cache/uv"), "UV_PYTHON_INSTALL_DIR": str(real / ".local/share/uv/python"), "PYTHONDONTWRITEBYTECODE": "1",
                "CARGO_HOME": str(self.folder / "cargo"), "RUSTUP_HOME": str(real / ".rustup"), "GOPATH": str(real / "go"), "GOCACHE": str(self.folder / "gocache"), "CARGO_TARGET_DIR": str(self.folder / "target"), "GOTOOLCHAIN": "local", "SETUPTOOLS_SCM_PRETEND_VERSION": "0.0.0", **({"GOPROXY": "off", "CARGO_NET_OFFLINE": "true", "UV_OFFLINE": "1"} if tests else {})}

    def run(self, argv: list[str], folder: str, *, tests: bool = False, quiet: bool = False, limit: int = LIMIT) -> tuple[int, list[str]]:
        """(exit code, the last lines). A program the project's code leaves behind is stopped with it."""
        program = argv[0] if "/" in argv[0] else which(argv[0])
        if not program:
            raise UpdateFailed(f"{argv[0]} is not on this {system.COMPUTER}")
        self.log("$ " + " ".join(argv if len(argv) < 14 else [*argv[:12], f"… and {len(argv) - 12} more"]))
        process = subprocess.Popen([*fence(self.kind, self.folder, tests=tests, tool=os.path.basename(argv[0])), program, *argv[1:]], cwd=self.files / folder, env=self.env(tests), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", start_new_session=True)
        ended, why = threading.Event(), []

        def watch() -> None:
            until = time.time() + limit
            while not ended.wait(.3):
                if self.stop.is_set() or time.time() > until:
                    why.append("stop" if self.stop.is_set() else "slow")
                    _kill(process.pid)
                    return
        threading.Thread(target=watch, daemon=True).start()
        lines: deque[str] = deque(maxlen=4000)
        try:
            assert process.stdout
            for line in process.stdout:
                line = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", line).rstrip()
                if line:
                    lines.append(line[:1000])
                    if not quiet:
                        self.log(line[:400])
            code = process.wait()
        finally:
            ended.set()
            _kill(process.pid)
            if process.stdout:
                process.stdout.close()
        if "stop" in why:
            raise Stopped("You stopped it. Your project is as it was")
        if "slow" in why:
            raise UpdateFailed(f"{argv[0]} took longer than {limit // 60} minutes, so it was stopped. Your project is as it was")
        return code, list(lines)


def _end_left_behind(folder: Path) -> None:
    """On a Mac a program that a test started in a group of its own outlives the test. It still works in the copy, and nothing else does, so that is how it is found. On Ubuntu the fence ends it."""
    if system.LINUX:
        return
    try:
        said = subprocess.run(["/usr/sbin/lsof", "-w", "-a", "-u", str(os.getuid()), "-d", "cwd", "-Fpn"], capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL).stdout
    except (OSError, subprocess.SubprocessError):
        return
    for number, place in re.findall(r"(?m)^p(\d+)\n(?:f.*\n)?n(.*)$", said):
        if inside(place, os.path.realpath(folder)):
            try:
                os.kill(int(number), signal.SIGKILL)
            except OSError:
                continue


def _kill(group: int) -> None:
    try:
        os.killpg(group, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


# ------------------------------------------------------------------ the steps for each kind
def _install(shop: Workshop, part: dict[str, Any]) -> str | None:
    """Put the packages in the copy as the lock file says. None when that works. Packages can't run install scripts."""
    folder, kind = part["dir"], part["kind"]
    here = shop.files / folder
    if kind == "npm":
        steps = [["npm", "ci", "--ignore-scripts"]]
    elif kind == "pnpm":
        steps = [["pnpm", "install", "--frozen-lockfile", "--ignore-scripts", "--package-import-method=copy"]]
    elif kind == "bun":
        steps = [["bun", "install", "--frozen-lockfile", "--ignore-scripts", "--backend=copyfile"]]
    elif kind == "uv":
        text = read_text(here / "uv.lock") or ""
        extras = [f"--extra={e}" for e in ("dev", "test", "tests", "testing") if re.search(rf"(?m)^provides-extras = .*\"{e}\"", text)]
        steps = [["uv", "sync", "--frozen", "--all-groups", "--no-install-local", *extras]] + ([["uv", "pip", "install", "pytest"]] if part["tests"] and not re.search(r'(?m)^name = "pytest"$', text) else [])
    elif kind == "requirements":
        steps = [["uv", "venv", "--clear", ".venv"], ["uv", "pip", "install", "-r", part["file"], *(["pytest"] if part["tests"] else [])]]
    elif kind == "cargo":
        steps = [["cargo", "fetch", "--locked"]]
    else:
        steps = [["go", "mod", "download"]]
    for argv in steps:
        code, said = shop.run(argv, folder, quiet=True)
        if code:
            shop.log("\n".join(said[-12:]))
            if any(re.search(r"--no-build|no-build|no binary distribution|no wheels|marked as `?--no-build", x) for x in said):
                return "one of its packages has to be built here, which runs code of that package, and the panel does not do that"
            return shop.clean(_telling(said)) or f"{argv[0]} reported a problem (code {code})"
    if kind == "uv":
        _own_python(shop, part)
    return None


def _own_python(shop: Workshop, part: dict[str, Any]) -> None:
    """The project's own code is not built and installed, because that would run it. Its tests find it by its folder instead."""
    for name in part["members"]:
        folder = shop.path(name).parent
        try:
            about = tomllib.loads(read_text(shop.path(name)) or "").get("project", {})
        except tomllib.TOMLDecodeError:
            continue
        site = next(iter((shop.files / part["dir"] / ".venv/lib").glob("python*/site-packages")), None)
        called, version = str(about.get("name") or ""), str(about.get("version") or "0.0.0")
        if not site or not re.fullmatch(r"[A-Za-z0-9][\w.-]*", called) or not re.fullmatch(r"[\w.!+-]+", version) or not inside(os.path.realpath(site), os.path.realpath(shop.files)):
            continue                                             # the project writes these itself, and they become the names of files
        plain = re.sub(r"[-_.]+", "_", called).lower()
        points_to, info = site / f"_{plain}.pth", site / f"{plain}-{version}.dist-info"
        if os.path.lexists(points_to) or os.path.lexists(info):          # what is there already can be a link that leads out of the copy
            continue
        points_to.write_text("\n".join(str(p) for p in (folder / "src", folder) if p.is_dir()) + "\n")
        (private_dir(info) / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {called}\nVersion: {version}\n")


def _telling(lines: list[str]) -> str:
    """The line of an error that says most."""
    good = [x.strip() for x in lines if re.search(r"(?i)\berror\b|failed|conflict|cannot|can't|not found|unsatisfiable|no solution", x) and not re.search(r"(?i)complete log|debug-0\.log|^npm (ERR!|error)\s*$|0 failed", x)]
    return re.sub(r"^npm (ERR!|error)\s*", "", good[0])[:240] if good else ""


def _move(shop: Workshop, part: dict[str, Any], mode: str, names: list[str], lists: projects.Lists, *, only: bool = False) -> str | None:
    """Change the lock file. None when that works. `only` moves nothing but `names` and what those need."""
    folder, kind = part["dir"], part["kind"]
    only = only or mode == "fixes"
    few = names if only else []
    if kind == "npm":
        argv = ["npm", "update", *few, "--package-lock-only", "--ignore-scripts", f"--min-release-age={WAIT_DAYS}"]
    elif kind == "pnpm":
        argv = ["pnpm", "update", *few, "--lockfile-only", "--no-save", "--ignore-scripts"]
    elif kind == "bun":
        argv = ["bun", "update", *few, "--lockfile-only", "--ignore-scripts", f"--minimum-release-age={WAIT_DAYS * 86400}", *(["--recursive"] if len(part["members"]) > 1 else [])]
    elif kind in ("uv", "requirements"):
        now = lockfiles.read(shop.files, folder, part["file"]) or {"packages": []}
        moves = _python_moves(now["packages"], names if mode == "fixes" or kind == "requirements" else None, lists)
        if not moves:
            return None
        if kind == "requirements":
            file = shop.path(part["file"] if folder == "." else f"{folder}/{part['file']}")
            text = file.read_text(encoding="utf-8")
            for name, (have, new) in moves.items():
                text = re.sub(rf"(?m)^({re.escape(name)}(?:\[[^\]]*\])?\s*==\s*){re.escape(have)}(?![\w.])", lambda m, new=new: m[1] + new, text)
            file.write_text(text, encoding="utf-8")
            return None
        argv = ["uv", "lock", *[x for name, (_, new) in moves.items() for x in ("-P", f"{name}<={new}")]]
    elif kind == "cargo":
        have = {(n, v) for n, v, _ in (lockfiles.read(shop.files, folder, "Cargo.lock") or {"packages": []})["packages"] if n in names}
        argv = ["cargo", "update", *[x for n, v in sorted(have) for x in ("-p", f"{n}@{v}")]] if only else ["cargo", "update"]
    else:
        new = {o["name"]: o["small"] for o in part["outdated"] if o["small"]} if mode != "fixes" else {}
        for r in part["risks"]:
            if r["small"] and (r["name"] not in new or version_key(r["fixed"]) > version_key(new[r["name"]])):
                new[r["name"]] = r["fixed"]
        argv = ["go", "get", *[f"{n}@v{v}" for n, v in sorted(new.items()) if n in names]]
    code, said = shop.run(argv, folder, quiet=True)
    if not code and kind == "go":
        code, said = shop.run(["go", "mod", "tidy"], folder, quiet=True)
    if code:
        shop.log("\n".join(said[-12:]))
        return shop.clean(_telling(said)) or f"{argv[0]} reported a problem (code {code})"
    return None


def _python_moves(packages: list[lockfiles.Package], names: list[str] | None, lists: projects.Lists) -> dict[str, tuple[str, str]]:
    """{name: (version now, the newest of the same line)}. Python projects often allow any newer version, so the limit has to come from here."""
    from concurrent.futures import ThreadPoolExecutor
    rows = {n: v for n, v, _ in packages if names is None or n in names}

    def one(name: str) -> tuple[str, str] | None:
        try:
            line = [v for v in lists.newest("PyPI", name) if projects.small("PyPI", rows[name], v) and version_key(v) > version_key(rows[name])]
        except (OSError, ValueError, KeyError):
            return None
        return (rows[name], line[-1]) if line else None
    with ThreadPoolExecutor(12) as pool:
        return {name: hit for name, hit in zip(rows, pool.map(one, rows)) if hit}


def _tests(part: dict[str, Any]) -> list[str] | None:
    kind = part["kind"]
    if not part["tests"]:
        return None
    if kind in ("npm", "pnpm", "bun"):
        return [TOOL[kind], "run", "test"]
    if kind in ("uv", "requirements"):
        return [".venv/bin/python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    return ["cargo", "test", "--locked", "--no-fail-fast"] if kind == "cargo" else ["go", "test", "./..."]


def broken(lines: list[str]) -> set[str]:
    """The names of the tests that failed, where the test tool names them."""
    text = "\n".join(lines)
    return {f"the package {p}" for p in re.findall(r"(?m)^FAIL\s+(\S+)(?:\s+\[[^\]\n]*\]|\s+[\d.]+s)\s*$", text)} | set(re.findall(r"(?m)^(?:FAILED|ERROR) (\S+(?:::\S+)*)", text)) | set(re.findall(r"(?m)^\s*--- FAIL: (\S+)", text)) | set(re.findall(r"(?m)^test (\S+) \.\.\. FAILED", text)) | set(re.findall(r"(?m)^\s*(?:✖|not ok \d+ -|✕|×) (.+?)(?: \(?\d[\d.]* ?ms\)?)?$", text))


@dataclass(frozen=True)
class Outcome:
    """How a run of the tests ended. "stopped" is when it failed without saying which test did: it may not have got to the tests at all."""
    state: str                                                # "passed", "failed", "stopped" or "none"
    names: frozenset[str] = frozenset()                       # the tests that failed
    ran: int | None = None                                    # how many tests ran, when that was said
    bad: int | None = None                                    # and how many of them failed
    summary: str = ""


def counted(lines: list[str]) -> tuple[int | None, int | None]:
    """(how many tests ran, how many of those failed), added up over everything that says so. None when nothing does."""
    text, ran, bad = "\n".join(lines), [], []
    for passed, failed in re.findall(r"(?m)^test result: \w+\. (\d+) passed; (\d+) failed", text):          # Cargo
        ran, bad = [*ran, int(passed) + int(failed)], [*bad, int(failed)]
    if not ran and (tap := re.findall(r"(?m)^(?:\S )?(tests|pass|fail) (\d+)$", text)):          # Node's own
        numbers = {k: int(v) for k, v in tap}
        ran, bad = [numbers.get("pass", 0) + numbers.get("fail", 0) if "pass" in numbers else numbers.get("tests", 0)], [numbers.get("fail", 0)]          # "tests" also counts those that were skipped
    if not ran:                                              # pytest, Jest, Vitest, Bun, Mocha
        for line in [x for x in lines if not re.match(r"\s*(Test Suites|Test Files|Snapshots)\b", x) and re.search(r"\b\d+ (passed|failed|errors?|passing|failing|pass|fail)\b", x)][-4:]:
            found = {k: int(n) for n, k in re.findall(r"\b(\d+) (passed|failed|errors?|passing|failing|pass|fail)\b", line)}
            ran, bad = [*ran, sum(found.values())], [*bad, sum(n for k, n in found.items() if not k.startswith("pass"))]
    if not ran and re.search(r"(?im)^\s*no tests? (files? )?(found|to run|were found)\b", text):
        return 0, 0
    if not ran and (go := re.findall(r"(?m)^(ok|FAIL|\?)\s+\S+\s+(.*)$", text)):
        if all("no test" in rest for _, rest in go):
            return 0, 0
    return (sum(ran), sum(bad)) if ran else (None, None)


def judge(code: int, said: list[str], eco: str) -> Outcome:
    ran, bad = counted(said)
    names = frozenset(broken(said))
    said = [x for x in said if not re.match(r"npm (notice|warn)\b|[>$] ", x)]          # what the package tool says itself is not a result
    summary = next((x.strip("= ") for x in reversed(said) if re.search(r"\d+ (passed|failed|errors?|tests?)\b|^ok\s|test result|^# pass", x)), said[-1] if said else "")[:160]
    if ran:
        summary = f"{ran} test{'s' if ran != 1 else ''} ran" + (f", {bad} failed" if bad else "")
    if code == 5 and eco == "PyPI" or not code and ran == 0:
        return Outcome("none", ran=ran, summary=summary)
    return Outcome("passed" if not code else "failed" if names or bad else "stopped", names, ran, bad, summary)


def _test(shop: Workshop, part: dict[str, Any]) -> Outcome:
    code, said = shop.run(_tests(part) or [], part["dir"], tests=True, quiet=True)
    out = judge(code, [shop.clean(x) for x in said], part["eco"])
    shop.log({"passed": "Passed", "failed": "Failed", "stopped": "Failed without a result", "none": "No tests were found"}[out.state] + (f": {out.summary}" if out.summary else ""))
    if code:
        shop.log("\n".join(said[-15:]))
    return out


def compare(first: Outcome, second: Outcome) -> tuple[str | None, str]:
    """(what the tests prove, in a sentence), or (None, why the update can't be kept)."""
    more = f" ({', '.join(sorted(second.names - first.names)[:3])})" if second.names - first.names else ""
    if second.state == "passed":
        if first.ran and second.ran is not None and second.ran < first.ran:
            return "unclear", f"Its tests pass, but only {second.ran} ran, and {first.ran} before. So nobody knows about the others"
        if first.ran and second.ran is None:
            return "unclear", f"Its tests pass, but they don’t say any more how many ran. Before it was {first.ran}"
        return "passed", f"Its tests pass{', as before' if first.state == 'passed' else ', and they failed before'}" + (f" ({second.summary})" if second.summary else "")
    if second.state == "none":
        return None, "Its tests are not found any more with the newer versions, so nothing was kept"
    if first.state == "passed":
        return None, f"Its tests pass now and fail with the newer versions, so nothing was kept{more}"
    if first.state == "stopped" and second.state == "stopped":
        return "unclear", "Its tests fail here even without the update, so they can’t tell whether it still works"
    if second.state == "stopped":
        return None, "Its tests stop halfway with the newer versions, and they did not before, so nothing was kept"
    if first.state == "stopped":
        return None, f"Its tests fail with the newer versions, and without them they could not be run to the end, so nothing was kept{more}"
    if more or first.bad is not None and second.bad is not None and second.bad > first.bad:
        return None, f"More of its tests fail with the newer versions than now, so nothing was kept{more}"
    if not first.names or not second.names or second.bad is not None and first.bad is None and second.bad > len(second.names) or first.ran and (second.ran is None or second.ran < first.ran):
        return "unclear", "Its tests fail with and without the update, and not in a way that can be compared"
    return "same", f"{len(first.names)} of its tests failed already, and no others fail now"


# ------------------------------------------------------------------ the update
def _git(folder: str | Path, *args: str, index: Path | None = None, text: str | None = None, timeout: int = 180) -> str:
    if not which("git"):
        raise UpdateFailed("git is not on this " + system.COMPUTER)
    env = {**projects.git_env(), **({"GIT_INDEX_FILE": str(index)} if index else {})}
    if not projects.git(folder, "config", "user.email"):
        env |= {f"GIT_{who}_{what}": value for who in ("AUTHOR", "COMMITTER") for what, value in (("NAME", system.NAME), ("EMAIL", "control-panel@localhost"))}
    try:
        done = subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", *args], cwd=str(folder), input=text, capture_output=True, text=True, errors="replace", timeout=timeout, env=env, **({} if text is not None else {"stdin": subprocess.DEVNULL}))  # type: ignore[call-overload]
    except (OSError, subprocess.SubprocessError) as error:
        raise UpdateFailed(f"git did not answer ({type(error).__name__})") from error
    if done.returncode:
        raise UpdateFailed("git said: " + (done.stderr.strip() or done.stdout.strip())[-300:])
    return done.stdout.strip()


def _differences(before: list[lockfiles.Package], after: list[lockfiles.Package], eco: str) -> list[dict[str, Any]]:
    """What moved, was added or went away between two lock files."""
    def by(rows: list[lockfiles.Package]) -> dict[str, list[str]]:
        out: dict[str, set[str]] = {}
        for name, version, _ in rows:
            out.setdefault(name, set()).add(version)
        return {n: sorted(v, key=version_key) for n, v in out.items()}
    old, new, out = by(before), by(after), []
    for name in sorted({*old, *new}):
        a, b = old.get(name, []), new.get(name, [])
        gone, came = [v for v in a if v not in b], [v for v in b if v not in a]
        if gone or came:
            have, now = (gone or a)[-1] if a else None, (came or b)[-1] if b else None
            out.append({"name": name, "from": have, "to": now, "big": bool(have and now and not projects.small(eco, have, now))})
    return out


def update(care: projects.Care, op: dict[str, Any], log: Log) -> dict[str, Any]:
    """Do it on the copy. Gives back what was kept, or raises with the reason why nothing was."""
    project, mode = care.find(op["project"]), op["mode"]
    if not project:
        raise UpdateFailed("That project is not in the list any more. Check again")
    own = projects._own_code([{"parts": p["parts"], "now": {"remote": p["remote"], "mine": p["mine"]}} for p in care.data["projects"]])
    root, head = project["path"], op["head"]
    if (care.data["kept"].get(project["id"]) or {}).get("state") == "ready":          # made by another window since the steps were shown
        raise UpdateFailed("There is an update ready for this project already. Put it in or throw it away first")
    if projects.runs_things(root) or projects.git(root, "rev-parse", "HEAD") != head or described(project, op["parts"]) != op.get("described", described(project, op["parts"])):
        raise UpdateFailed("The project changed since the steps were shown. Check it again first")
    parts = [p for p in project["parts"] if p["id"] in op["parts"]]
    if why := next((w for p in parts if (w := cannot(project, p))), None):
        raise UpdateFailed(why)
    shop, stop = Workshop(op["stop"], log, fenced=bool(op.get("fenced"))), op["stop"]
    try:
        done, left = [], []
        inside_own = lambda eco, name: eco in ("Go", "SwiftURL") and (own(name) or not care.lists.for_all(name))  # noqa: E731
        shop.fill(root, head, project["name"])
        if why := next((w for p in parts if (w := _other_settings(Path(root), shop.files, p))), None) or _harmful(Path(root), shop, _git(root, "ls-tree", "-r", "--name-only", "-z", head).split("\0"), project, care.lists, inside_own):
            raise UpdateFailed(f"{why}. Your project is as it was")
        for part in parts:
            if stop.is_set():
                raise Stopped("You stopped it. Your project is as it was")
            where = part["file"] if part["dir"] == "." else f"{part['dir']}/{part['file']}"
            earlier = {name: data for x in done for name, data in x["files"].items()}

            def fresh() -> None:
                shop.fill(root, head, project["name"])
                for name, data in earlier.items():             # the parts that were updated already belong to it now
                    _write(shop, name, data)
            result = _one(shop, part, mode, care.lists, fresh, inside_own)
            (done if result["ok"] else left).append({**result, "part": part["id"], "where": where})
            log(f"{where}: {result['said']}")
        if not done:
            raise UpdateFailed((left[0]["said"] if len(left) == 1 else "None of the updates could be kept: " + "; ".join(f"{x['where']}: {x['said']}" for x in left)) + ". Your project is as it was")
        # From here on nothing of the copy counts any more: the bytes were taken before any test ran, and this list of files is one the project's code can't reach.
        kept_files = {name: data for x in done for name, data in x["files"].items()}
        files, index, blob = sorted(kept_files), shop.own / "index", shop.own / "file"
        _git(root, "read-tree", head, index=index)
        for file in files:
            blob.write_bytes(kept_files[file])
            mode_ = (_git(root, "ls-files", "-s", "--", file, index=index).split() or ["100644"])[0]
            _git(root, "update-index", "--add", "--cacheinfo", f"{mode_},{_git(root, 'hash-object', '-w', f'--path={file}', str(blob))},{file}", index=index)
        changed = _git(root, "diff-index", "--cached", "--name-only", "-z", head, index=index).split("\0")
        if not {c for c in changed if c} <= set(files):
            raise UpdateFailed("The result holds other changes than the newer versions, so nothing was kept. Your project is as it was")
        moved = [m for x in done for m in x["moved"]]
        text = f"Update {len(moved)} package{'s' if len(moved) != 1 else ''}\n\n" + "\n".join(f"- {m['name']} {m['from'] or 'new'} -> {m['to'] or 'removed'}" for m in moved[:200]) + "\n"
        commit = _git(root, "commit-tree", _git(root, "write-tree", index=index), "-p", head, text=text)
        base = f"panel-updates-{date.today().isoformat()}"
        branch = next(b for b in (base, *(f"{base}-{n}" for n in range(2, 99))) if not projects.git(root, "rev-parse", "--verify", "-q", f"refs/heads/{b}"))
        proofs = {x["proof"] for x in done}
        kept = {"state": "ready", "path": root, "branch": branch, "commit": commit, "base": head, "on": project["branch"], "when": time.time(), "mode": mode, "files": files, "moved": moved, "left": [{"where": x["where"], "said": x["said"]} for x in left],
                "proof": next(p for p in ("none", "unclear", "same", "passed") if p in proofs), "said": [{"where": x["where"], "said": x["said"], "proof": x["proof"]} for x in done], "fenced": bool(shop.kind)}
        earlier_one = care.data["kept"].get(project["id"])
        care.data["kept"][project["id"]] = kept                  # written down first, so that a branch is never there without anybody knowing where it came from
        try:
            care.save()
            _git(root, "update-ref", f"refs/heads/{branch}", commit, "0" * 40)
        except (UpdateFailed, OSError):
            care.data["kept"].pop(project["id"], None)
            if earlier_one:
                care.data["kept"][project["id"]] = earlier_one
            care.save()
            raise
        return kept
    except OSError as error:
        raise UpdateFailed(f"{error.strerror or type(error).__name__}. Your project is as it was") from error
    finally:
        shop.close()


def _other_settings(root: Path, copy: Path, part: dict[str, Any]) -> str | None:
    """The copy is what was committed. When what says where packages come from is another file in the project, they could come from somewhere else."""
    for mine, there in zip(lockfiles._up(root, part["dir"]), lockfiles._up(copy, part["dir"])):
        for name in (".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml", ".bunfig.toml", "uv.toml", "pip.conf", ".venv/pip.conf", "venv/pip.conf", ".cargo/config.toml", ".cargo/config", "nuget.config", "NuGet.config", "NuGet.Config"):
            texts = [read_text(place / name, 500_000) if os.path.lexists(place / name) else "" for place in (mine, there)]
            if None in texts or texts[0] != texts[1]:        # also when it was taken away and that is not committed yet
                return f"{name} in the project is not in git the way it is now. It says where packages come from, so the copy could take them from another place"
        if part.get("kind") == "requirements" and lockfiles.named_lists(root, part["dir"], part["file"]) != lockfiles.named_lists(copy, part["dir"], part["file"]):
            return f"{part['file']} in the project names other lists of packages than the one in git, so the copy could take them from another place"
        if _python_lists(mine / "pyproject.toml") != _python_lists(there / "pyproject.toml"):
            return "pyproject.toml in the project is not in git the way it is now. It says where packages come from, so the copy could take them from another place"
    return None


def _python_lists(file: Path) -> Any:
    """The part of pyproject.toml that says where packages come from."""
    try:
        tools = tomllib.loads(read_text(file, 2_000_000) or "").get("tool", {})
        uv = {k: v for k, v in tools.get("uv", {}).items() if k in ("index", "index-url", "extra-index-url", "find-links", "no-index", "sources", "pip", "index-strategy")}
        return uv, tools.get("poetry", {}).get("source"), tools.get("pdm", {}).get("source")
    except (ValueError, AttributeError):
        return "unreadable"


def _harmful(root: Path, shop: Workshop, names: list[str], project: dict[str, Any], lists: projects.Lists, private: Callable[[str, str], bool]) -> str | None:
    """Looked at once more in what was committed, because that is what gets installed. The check of the project goes by the files as they are now."""
    files = [(os.path.dirname(n) or ".", os.path.basename(n)) for n in names if lockfiles.interesting(os.path.basename(n))]
    every, unread = lockfiles.parts(shop.files, files, P.home)          # the same look as the check of the project, so what could be private is left out
    if unread and any(n in unread for n in (f"{p['dir']}/{p['file']}".removeprefix("./") for p in project["parts"])):
        return f"{unread[0]} can’t be read as it was committed, so nothing was installed"
    mine = {(p["dir"], p["file"]): p for p in lockfiles.parts(root, [f for f in files if (root / f[0] / f[1]).is_file()], P.home)[0]}          # what could be private by the settings that are here now stays out too
    rows = set()
    for p in every:
        here = mine.get((p["dir"], p["file"]))
        if not p["packages"] or here and here.get("private") and p["eco"] != "npm" or _other_settings(root, shop.files, p):          # the scopes of npm are in files that are the same in both
            continue
        rows |= {(p["eco"], n, v) for n, v, _ in p["packages"]}
        if p["kind"] == "requirements":                      # installing it also installs what is in the files it names
            more, whole = lockfiles.brought_in(shop.files, p["dir"], p["file"])
            closed = any(lockfiles.python_private(base, str(f.parent.relative_to(shop.files)), f.name, P.home) for f in more for base in (shop.files, root) if whole)          # each of them can have settings of its own beside it
            if (not whole or closed) and any((q["dir"], q["file"]) == (p["dir"], p["file"]) for q in project["parts"]):
                return f"A file that {p['file']} brings in " + ("may get its packages from a list that is not public, so they could not be looked up" if whole else "can’t be read as it was committed") + ", and nothing was installed"
            if closed or not whole:
                continue
            rows |= {("PyPI", n, v) for f in more for n, v, _ in lockfiles.requirements(read_text(f, 5_000_000) or "")[0]}
    try:
        found = lists.known_problems(sorted(r for r in rows if not private(r[0], r[1])), lambda text: None) if rows else {}
    except (OSError, ValueError, KeyError) as error:
        return f"The list of known security problems did not answer ({type(error).__name__}), so nothing was installed"
    bad = sorted({name for (_, name, _), hits in found.items() if any(h["level"] == "MALWARE" for h in hits)})
    return f"{', '.join(bad[:3])} is known to be harmful, and it is in what was committed last, so nothing was installed" if bad else None


def described(project: dict[str, Any], parts: list[str]) -> list[Any]:
    """What the person saw when the steps were shown. When any of it is different by now, they have to look again."""
    return [project["branch"], project["lock"], project["closed"], *sorted([p["id"], p["kind"], p["tests"], p["made"], sorted(p["members"]), [r["name"] for r in p["risks"] if r["level"] == "malware"]] for p in project["parts"] if p["id"] in parts)]


def _write(shop: Workshop, name: str, data: bytes) -> None:
    path = shop.path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _one(shop: Workshop, part: dict[str, Any], mode: str, lists: projects.Lists, fresh: Callable[[], None], private: Callable[[str, str], bool]) -> dict[str, Any]:
    """One part: does it work now, does it still work after the update? `said` is the answer in one sentence. `fresh` makes a new copy."""
    folder, file, eco = part["dir"], part["file"], part["eco"]
    here = lambda f: f if folder == "." else f"{folder}/{f}"  # noqa: E731
    names = sorted({*part["members"], *(here(f) for f in (file, *LISTS.get(part["kind"], ())))})
    no = lambda said: {"ok": False, "said": said}  # noqa: E731
    now = lambda: {n: shop.path(n).read_bytes() for n in names if shop.path(n).is_file()}  # noqa: E731
    lists_of = [(os.path.dirname(n) or ".", os.path.basename(n)) for n in part["members"]]

    def read() -> tuple[dict[str, Any], dict[str, Any]]:
        """The lock file: everything in it, and what of it anybody may know about."""
        every = lockfiles.read(shop.files, folder, file, P.home)
        known = next((p for p in lockfiles.parts(shop.files, [(folder, file), *lists_of], P.home)[0] if (p["dir"], p["file"]) == (folder, file)), None)
        if not every or not known:
            raise UpdateFailed(f"{here(file)} can’t be read, so nothing was kept. Your project is as it was")
        return every, known
    fresh()
    if hook := _starts_things(shop, part):
        return no(f"{hook} lets this project run code of its own while packages are installed, and the panel does not do that")
    was, (first_list, _) = now(), read()
    before = first_list["packages"]
    shop.log("First as it is now")
    works = _install(shop, part)
    tests = bool(_tests(part)) and works is None
    first = _test(shop, part) if tests else Outcome("none")
    tests = first.state != "none"
    shop.log("Now with the newer versions, on a new copy")
    names_for = wanted(part, mode)
    fresh()
    if wrong := _move(shop, part, mode, names_for, lists):
        return no(f"The new versions could not be worked out ({wrong})")

    def steps() -> list[dict[str, Any]]:
        every, known = read()
        asked = {*known["direct"], *(k.rpartition(" ")[2] for k in every["own"])}
        rows = _differences(before, every["packages"], eco)
        others = {k.rpartition(" ")[2] for k, v in every["own"].items() if first_list["own"].get(k, v) != v} - {m["name"] for m in rows}          # the project itself went to another version that was there already, for others
        rows += [{"name": n, "from": None, "to": None, "big": False} for n in sorted(others)]
        return [_own_step(m, first_list["own"], every["own"], eco) if m["name"] in asked else {**m, "direct": False} for m in rows]
    moved = steps()
    big = lambda: sorted(m["name"] for m in moved if m["big"] and m["direct"])  # noqa: E731
    if (too_far := big()) and mode != "fixes" and part["kind"] in ("npm", "pnpm", "bun", "cargo"):
        shop.log(f"The project’s own rules also let {', '.join(too_far[:3])} take a big step. Once more, for the small steps alone")
        fresh()
        few = [n for n in names_for if n not in too_far]
        if wrong := _move(shop, part, mode, few, lists, only=True) if few else None:
            return no(f"The new versions could not be worked out ({wrong})")
        moved = steps()
    if too_far := big():
        return no(f"This would also take {', '.join(too_far[:3])} to a new first number, which is a big step. The project’s own rules allow that, so nothing was kept")
    if not moved:
        return no("The project’s own rules hold these packages at the versions it has, so there was nothing to update")
    after_list, open_list = read()
    after = after_list["packages"]
    # What gets kept is what is in these files now. Nothing the project's code does from here on can change that.
    files = {n: data for n, data in now().items() if data != was.get(n)}
    wrong, still = _known(part, before, open_list["packages"], lists, private)
    if wrong:
        return no(wrong)
    left = [r for r in part["risks"] if r["fixed"] and r["name"] in names_for and not _solved(r, before, after, still)] if mode == "fixes" else []
    if mode == "fixes" and len(left) == sum(1 for r in part["risks"] if r["fixed"] and r["name"] in names_for):
        return no("The project’s own rules don’t allow the versions without the security problems, so nothing was kept")
    more = f". Still with a known problem: {', '.join(sorted({r['name'] for r in left})[:5])}" if left else ""
    if wrong := _install(shop, part):
        return no(f"With the newer versions the packages do not install ({wrong}), so nothing was kept" if works is None else f"Its packages don’t install here, before or after the update ({works}), so there is no way to check it")
    good = {"ok": True, "files": files, "moved": moved}
    if not tests:
        return {**good, "proof": "none" if works is None else "unclear", "said": ("It installs, but it has no tests, so nobody has checked that it still works" if works is None else "It installs now, and it did not before, so its tests could not be compared") + more}
    second = _test(shop, part)
    if second.state != "passed" and first.state == "passed":
        shop.log("Once more, on another new copy, because some tests fail now and then")
        fresh()
        for name, data in files.items():
            _write(shop, name, data)
        if wrong := _install(shop, part):
            return no(f"With the newer versions the packages do not install a second time ({wrong}), so nothing was kept")
        second = _test(shop, part)
    proof, said = compare(first, second)
    return {**good, "proof": proof, "said": said + more} if proof else no(said)


def _own_step(moved: dict[str, Any], old: dict[str, str], new: dict[str, str], eco: str) -> dict[str, Any]:
    """The same package can also be there for others, in other versions. For the project itself its own one counts."""
    rows = [(old[k], new[k]) for k in old if k.rpartition(" ")[2] == moved["name"] and k in new]
    if not rows:                                             # this kind of lock file does not say which one that is
        return {**moved, "direct": True}
    changed = [r for r in rows if r[0] != r[1]]
    if not changed:
        return {**moved, "direct": False}
    have, now = next((r for r in changed if not projects.small(eco, *r)), changed[0])
    return {**moved, "direct": True, "from": have, "to": now, "big": not projects.small(eco, have, now)}


_STARTS = {"cargo": (r"""(?m)^\s*["']?(?:[\w-]+["']?\s*\.\s*["']?)*(?:rustc(?:-[\w-]+)?|rustdoc|credential-[\w-]+|global-credential-providers|include|path)["']?\s*=""", (".cargo/config.toml", ".cargo/config", "rust-toolchain.toml")),
           "npm": (r"(?im)^\s*(?:git|shell|script-shell|node-options|onload-script|node-gyp|globalconfig|userconfig|prefix|init-module)\s*=", (".npmrc",)),
           "uv": (r"(?m)^\s*(?:python-install-mirror|pypy-install-mirror|python-downloads-json-url|keyring-provider)\s*=", ("uv.toml", "pyproject.toml"))}


def _starts_things(shop: Workshop, part: dict[str, Any]) -> str | None:
    """A setting of the project that makes its package tool start a program. Tests run behind a fence, but installing needs the internet and your own downloads."""
    folder, kind = part["dir"], {"pnpm": "npm", "requirements": "uv"}.get(part["kind"], part["kind"])
    if part["kind"] == "pnpm" and (hook := _pnpm_hook(shop, folder)):
        return hook
    pattern, names = _STARTS.get(kind, ("", ()))
    for place in lockfiles._up(shop.files, folder):
        if found := next((n for n in names if re.search(pattern, read_text(place / n, 500_000) or "")), None):
            return f"A setting in {found}"
    return None


def commands(part: dict[str, Any], mode: str, root: str) -> list[str]:
    """What will be started, for the page. The names of packages are left out of the long ones."""
    tool = TOOL[part["kind"]]
    install = {"npm": "npm ci --ignore-scripts", "pnpm": "pnpm install --frozen-lockfile --ignore-scripts", "bun": "bun install --frozen-lockfile --ignore-scripts", "uv": "uv sync --frozen --all-groups --no-install-local", "requirements": f"uv pip install -r {part['file']}",
               "cargo": "cargo fetch --locked", "go": "go mod download"}[part["kind"]]
    move = {"npm": "npm update --package-lock-only --ignore-scripts", "pnpm": "pnpm update --lockfile-only --no-save --ignore-scripts", "bun": "bun update --lockfile-only --ignore-scripts", "uv": "uv lock -P …", "cargo": "cargo update", "go": "go get …"}.get(part["kind"])
    tests = " ".join(_tests(part) or [])
    if tests and part["eco"] == "npm":
        try:
            place = "package.json" if part["dir"] == "." else f"{part['dir']}/package.json"
            scripts = json.loads(projects.git(root, "show", f"HEAD:{place}") or "{}")["scripts"]          # what was committed is what runs, and not what is in the folder now
            what = " && ".join(hide_words(str(scripts[n])) for n in ("pretest", "test", "posttest") if scripts.get(n))
            tests += f"   (which is: {what[:400]}{'…' if len(what) > 400 else ''})"
        except (ValueError, KeyError, TypeError):
            pass
    where = "" if part["dir"] == "." else f"   in {part['dir']}"
    return [f"{x}{where}" for x in (install, move or f"{tool}: new versions in {part['file']}", tests) if x]


def _pnpm_hook(shop: Workshop, folder: str) -> str | None:
    """A file of the project that pnpm would start by itself."""
    for place in {shop.files, shop.files / folder}:
        if found := next((n for n in (".pnpmfile.cjs", ".pnpmfile.mjs", "pnpmfile.js") if os.path.lexists(place / n)), None):
            return found
        if re.search(r"(?im)^\s*(?:global-?)?pnpmfile\s*[:=]|^\s*config-?dependencies\s*[:=]", "\n".join(read_text(place / n, 500_000) or "" for n in ("pnpm-workspace.yaml", ".npmrc"))):
            return "One of its settings"
    return None


def _solved(risk: dict[str, Any], before: list[lockfiles.Package], after: list[lockfiles.Package], still: dict[str, set[str]]) -> bool:
    """Whether the version with the problem is gone, and no other one that is too old took its place. `still` is what the list says about the new versions: a problem can come back in a later one."""
    if {i for p in risk.get("problems") or [] if p.get("fixed") for i in (p["id"], p["see"])} & still.get(risk["name"], set()):
        return False
    had, has = ({v for n, v, _ in rows if n == risk["name"]} for rows in (before, after))
    return risk["have"] not in has and not any(version_key(v) < version_key(risk["fixed"]) for v in has - had)


def _known(part: dict[str, Any], before: list[lockfiles.Package], after: list[lockfiles.Package], lists: projects.Lists, private: Callable[[str, str], bool]) -> tuple[str | None, dict[str, set[str]]]:
    """Why the new versions can't be used: one of them is known to be harmful, or nobody could look. And which problems each of them has.
    `after` only has the packages that may be looked up."""
    old = {(n, v) for n, v, _ in before}
    new = [(part["eco"], n, v) for n, v, _ in after if (n, v) not in old and not private(part["eco"], n)]
    try:
        found = lists.known_problems(new, lambda text: None) if new else {}
    except (OSError, ValueError, KeyError) as error:
        return f"The list of known security problems did not answer ({type(error).__name__}), so nobody could look whether the new versions are safe", {}
    bad = sorted({name for (_, name, _), hits in found.items() if any(h["level"] == "MALWARE" for h in hits)})
    still: dict[str, set[str]] = {}
    for (_, name, _), hits in found.items():
        still.setdefault(name, set()).update(i for h in hits for i in (h.get("id"), *(h.get("aliases") or [])))
    return (f"The newer version of {', '.join(bad[:3])} is known to be harmful, so nothing was kept" if bad else None), still


# ------------------------------------------------------------------ afterwards
def _kept(care: projects.Care, project: str, *states: str) -> dict[str, Any]:
    return _still_ours(care.data["kept"].get(project), *states)


def _still_ours(kept: dict[str, Any] | None, *states: str) -> dict[str, Any]:
    """The checks before anything in the project changes, each time again: what it is can have changed since the update was made."""
    if not kept or kept["state"] not in states:
        raise UpdateFailed("That update is not there any more. Check the project again")
    if reason := diskspace.protected_project(kept["path"]):
        raise UpdateFailed(f"The project can’t be changed here any more. {reason}")
    if projects.runs_things(kept["path"]):
        raise UpdateFailed("The project’s git settings start other programs now, so the panel leaves it alone")
    return kept


def big_steps(kept: dict[str, Any]) -> list[str]:
    """The packages the project asks for itself that go to a new first number. What those bring along does that all the time, without it meaning much."""
    return [f"{m['name']} ({m['from']} to {m['to']})" for m in kept["moved"] if m["big"] and m.get("direct")]


def _open_somewhere(kept: dict[str, Any]) -> str | None:
    """Why the branch with the update has to stay: somebody has it open, in the project itself or in another folder of it, or nobody can tell."""
    said = projects.git(kept["path"], "worktree", "list", "--porcelain")
    if said is None:
        return "git did not say whether it is open somewhere"
    return "it is open in another folder" if f"branch refs/heads/{kept['branch']}" in said.splitlines() else None


def _tip(kept: dict[str, Any]) -> str | None:
    return projects.git(kept["path"], "rev-parse", "--verify", "-q", f"refs/heads/{kept['branch']}")


def why_not_use(kept: dict[str, Any]) -> str | None:
    """Why the update can't simply be put in right now."""
    root = kept["path"]
    if reason := diskspace.protected_project(root):
        return f"The project can’t be changed here any more. {reason}"
    if projects.runs_things(root):                           # before git looks at any file
        return "The project’s git settings start other programs now, so the panel leaves it alone"
    if projects.git(root, "symbolic-ref", "-q", "--short", "HEAD") != kept["on"]:
        return f"The project is on another branch now. The update was made for {kept['on']}"
    head = projects.git(root, "rev-parse", "HEAD")
    if head == kept["commit"]:                               # it is in already: an earlier try got that far, or somebody merged the branch
        return None
    if head != kept["base"]:
        return f"{kept['on']} has changed since. Throw this update away and make a new one"
    if any((Path(root) / ".git" / name).exists() for name in ("MERGE_HEAD", "rebase-merge", "rebase-apply", "CHERRY_PICK_HEAD")):
        return "The project is in the middle of something else in git"
    if own := next((f for f in kept["files"] if os.path.lexists(Path(root) / f) and projects.git(root, "cat-file", "-e", f"{kept['base']}:{f}") is None), None):
        return f"The project has a {own} that is not in git, and the update brings its own. Move yours somewhere else first, so that it does not get lost"
    said = projects.git(root, "status", "--porcelain", "--ignored", "--", *kept["files"])
    if said is None or said:
        return "You have changes that are not committed yet in " + ", ".join(kept["files"][:3]) + ". Commit them first, so that nothing gets lost"
    return None


def use(care: projects.Care, project: str, log: Log) -> None:
    """Move the open branch on to the update. git refuses when that would touch something that is not committed."""
    kept = _kept(care, project, "ready")
    if why := why_not_use(kept):
        raise UpdateFailed(why)
    tip = _tip(kept)
    if projects.git(kept["path"], "rev-parse", "HEAD") != kept["commit"]:
        if tip != kept["commit"]:
            raise UpdateFailed(f"The branch {kept['branch']} is not the way the panel made it any more, so it was left alone. Merge it yourself, or ask Claude Code to")
        _git(kept["path"], "merge", "--ff-only", "--no-overwrite-ignore", "-q", kept["commit"])
        if projects.git(kept["path"], "rev-parse", "HEAD") != kept["commit"]:
            raise UpdateFailed("git did not take the update over")
    if why := _open_somewhere(kept):
        log(f"The branch {kept['branch']} stays, because {why}")
    elif tip == kept["commit"]:
        try:
            _git(kept["path"], "update-ref", "-d", f"refs/heads/{kept['branch']}", kept["commit"])
        except UpdateFailed as error:                        # the update is in; a branch too many does no harm
            log(f"The branch {kept['branch']} could not be deleted: {error}")
    log(f"{kept['on']} now has the update")
    care.data["kept"][project] = {**kept, "state": "used", "used": time.time()}
    care.save()


def take_out(care: projects.Care, project: str, log: Log, mine: dict[str, Any] | None = None) -> None:
    """The reverse of `use`. `mine` is the update as it went in: by now the list can hold a newer one."""
    last = care.data["kept"].get(project)
    if mine and last and last["commit"] != mine["commit"] and last["state"] == "ready":
        raise UpdateFailed("There is a newer update ready for this project, made on top of this one. Put that in or throw it away first")
    kept = _still_ours({**mine, "state": "used"} if mine else last, "used", "ready")          # the list only changes once it is out. "ready" when a crash came after it went in and before that was written down
    head, there = projects.git(kept["path"], "rev-parse", "HEAD"), _tip(kept)
    on = projects.git(kept["path"], "symbolic-ref", "-q", "--short", "HEAD") == kept["on"]
    if on and head == kept["base"] and there == kept["commit"]:          # an earlier try got this far, and only the list was not written any more
        care.data["kept"][project] = {**kept, "state": "ready"}
        care.save()
        log(f"{kept['on']} is at the versions from before already")
        return
    if not on or head != kept["commit"]:
        raise UpdateFailed(f"{kept['on']} has changed since the update went in, so taking it out could lose that work. Ask Claude Code to revert the commit {kept['commit'][:8]}")
    if there not in (None, "", kept["commit"]):
        raise UpdateFailed(f"There is another branch called {kept['branch']} now. Rename it first")
    if not there:                                            # first, because this changes nothing in the project when the rest does not work
        _git(kept["path"], "update-ref", f"refs/heads/{kept['branch']}", kept["commit"], "0" * 40)
    # Only the files of the update go back. What is staged, changed or new stays that way, and git refuses when that is in one of these files.
    projects.git(kept["path"], "update-index", "-q", "--refresh")
    _git(kept["path"], "read-tree", "-m", "-u", kept["commit"], kept["base"])
    try:
        _git(kept["path"], "update-ref", f"refs/heads/{kept['on']}", kept["base"], kept["commit"])
    except UpdateFailed:
        _git(kept["path"], "read-tree", "-m", "-u", kept["base"], kept["commit"])          # the files have to fit the branch again
        raise
    log(f"{kept['on']} is back at the versions from before")
    care.data["kept"][project] = {**kept, "state": "ready"}
    care.save()


def throw_away(care: projects.Care, project: str, log: Log) -> dict[str, Any]:
    kept = _kept(care, project, "ready")
    if why := _open_somewhere(kept):                         # git would leave that folder without a branch
        raise UpdateFailed(f"The branch {kept['branch']} stays, because {why}. " + ("Try again later" if "did not say" in why else f"Go back to {kept['on']} there first"))
    _git(kept["path"], "update-ref", "-d", f"refs/heads/{kept['branch']}", kept["commit"])
    care.data["kept"].pop(project, None)
    try:
        care.save()
    except OSError as error:                                 # the branch is gone, so this has to be on record as a step that can be undone
        log(f"The list of projects could not be written: {error.strerror or error}")
    log(f"Deleted the branch {kept['branch']}")
    return kept


def bring_back(care: projects.Care, project: str, kept: dict[str, Any], log: Log) -> None:
    now = care.data["kept"].get(project, {})
    if not inside(kept["path"], P.home) or now.get("state") == "ready" and now.get("commit") != kept["commit"]:
        raise UpdateFailed("There is a newer update for this project already")
    _still_ours({**kept, "state": "ready"}, "ready")
    _git(kept["path"], "update-ref", f"refs/heads/{kept['branch']}", kept["commit"], "0" * 40)
    care.data["kept"][project] = {**kept, "state": "ready"}
    care.save()
    log(f"The branch {kept['branch']} is back")


def sweep() -> None:
    """Copies left over from a panel that was closed in the middle. Not while another panel is still working on one."""
    folder = P.state / "workshop"
    try:
        with only_one(wait=False):
            if folder.is_dir():
                shutil.rmtree(folder, ignore_errors=True)
    except Busy:
        return
