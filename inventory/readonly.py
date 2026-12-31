"""Makes sure that looking at this Mac changes nothing on it.

The collectors start programs that should only answer a question. Which program answers, and what else it does, can
depend on the folder and the settings it is started with. So before the first collector runs, this takes away what a
project or a shell could add, and tells macOS not to download files that are only in iCloud.
Pure Python 3.11+ standard library only.
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from typing import Any

SF_DATALESS = 0x40000000
BIN = ("/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin", "~/.local/bin", "~/.cargo/bin", "~/.docker/bin", "~/.bun/bin", "~/.deno/bin", "~/.dotnet", "~/.dotnet/tools", "~/Library/pnpm", "~/go/bin", "/Applications/Docker.app/Contents/Resources/bin")
# Settings that make a program load something else, or print private values with its version.
_UNSET = re.compile(r"^(JAVA_HOME|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|JDK_JAVA_OPTIONS|JAVA_OPTS|NODE_OPTIONS|NODE_PATH|PYTHON(PATH|HOME|STARTUP|WARNINGS|INSPECT)|VIRTUAL_ENV|CONDA_.*|RUBYOPT|RUBYLIB|PERL5(OPT|LIB)|RUSTUP_TOOLCHAIN|RUSTC_WRAPPER|GOFLAGS|DYLD_.*|LD_.*|BASH_ENV|ENV|GIT_.*|npm_config_.*|YARN_.*|BUN_.*)$", re.I)
_SET = {
    "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1",
    "GIT_CONFIG_COUNT": "8", "GIT_CONFIG_KEY_4": "filter.lfs.clean", "GIT_CONFIG_VALUE_4": "", "GIT_CONFIG_KEY_5": "filter.lfs.smudge", "GIT_CONFIG_VALUE_5": "", "GIT_CONFIG_KEY_6": "filter.lfs.process", "GIT_CONFIG_VALUE_6": "", "GIT_CONFIG_KEY_7": "filter.lfs.required", "GIT_CONFIG_VALUE_7": "false", "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "false", "GIT_CONFIG_KEY_1": "core.hooksPath", "GIT_CONFIG_VALUE_1": "/dev/null",
    "GIT_CONFIG_KEY_2": "log.showSignature", "GIT_CONFIG_VALUE_2": "false", "GIT_CONFIG_KEY_3": "submodule.recurse", "GIT_CONFIG_VALUE_3": "false",
    "GOTOOLCHAIN": "local", "RUSTUP_AUTO_INSTALL": "0", "COREPACK_ENABLE_PROJECT_SPEC": "0", "COREPACK_ENABLE_NETWORK": "0", "COREPACK_ENABLE_DOWNLOAD_PROMPT": "0", "YARN_IGNORE_PATH": "1", "npm_config_update_notifier": "false", "npm_config_manage_package_manager_versions": "false", "PNPM_CONFIG_MANAGE_PACKAGE_MANAGER_VERSIONS": "false",
    "HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ANALYTICS": "1", "PYTHONDONTWRITEBYTECODE": "1", "DO_NOT_TRACK": "1",
}
_RUNS = re.compile(r"(?i)^(filter\.|include(if)?\.|gpg\.(.+\.)?program$|diff\.external$)")
_LFS = {"filter.lfs.clean": "git-lfs clean -- %f", "filter.lfs.smudge": "git-lfs smudge -- %f", "filter.lfs.process": "git-lfs filter-process", "filter.lfs.required": "true"}
_done = False
_guarded: bool | None = None                               # whether macOS promised not to download anything. None before that was asked
_ROOTS = ("/opt/", "/usr/", "/bin", "/sbin", "/System/", "/Applications/", "/Library/", "/nix/", "/run/", "/var/")
_LOCAL_DOCKER = {"ps", "images", "image", "volume", "network", "inspect", "version", "context", "container", "system", "--version", "-v"}          # what docker does without its plugins


def no_downloads() -> bool:
    """Tell macOS that this program and what it starts never fetch files from iCloud. Reading one then fails instead."""
    if sys.platform != "darwin":
        return False
    try:
        return ctypes.CDLL(None, use_errno=True).setiopolicy_np(3, 0, 1) == 0          # IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_PROCESS, IOPOL_MATERIALIZE_DATALESS_FILES_OFF
    except (OSError, AttributeError):
        return False


def search_path(path: str) -> str:
    """Where programs may come from: not from a project or an environment that happens to be open."""
    kept = []
    for folder in [*path.split(":"), *BIN]:
        full = os.path.expanduser(folder)
        if not (full + "/").startswith((*_ROOTS, str(Path.home()) + "/")):          # a project on another disk, for example
            continue
        if os.path.isabs(full) and not re.search(r"/node_modules(/|$)|/\.?venv(/|$)|/\.direnv(/|$)", full) and not os.path.exists(os.path.join(os.path.dirname(full.rstrip("/")), "pyvenv.cfg")) and not _in_project(full) and full not in kept:
            kept.append(full)
    return ":".join(kept)


def _in_project(folder: str) -> bool:
    home = Path.home()
    return any((parent / ".git").exists() for parent in (Path(folder), *Path(folder).parents) if parent != home and home in parent.parents)


def prepare() -> None:
    """Once, before the first collector."""
    global _done, _guarded
    if _done:
        return
    _done = True
    _guarded = no_downloads()
    path = search_path(os.environ.get("PATH", ""))
    for name in [n for n in os.environ if _UNSET.match(n)]:
        del os.environ[name]
    os.environ.update(_SET, PATH=path)
    sys.path[:] = [os.path.abspath(p) for p in sys.path]     # they can be written from the folder this was started in
    os.chdir("/")                                            # no project, so nothing that a project says about its tools counts


def in_cloud(path: str | Path) -> bool:
    """Whether a file or folder, or one above it, is only in iCloud. Looks at its flags, which downloads nothing."""
    place = Path(os.path.expanduser(str(path)))
    for part in (place, *place.parents):
        try:
            if getattr(os.lstat(part), "st_flags", 0) & SF_DATALESS:
                return True
        except OSError:
            continue
    return False


def git_runs_programs(repo: str | Path) -> bool:
    """Whether the settings of a repository make git start a program when it looks for changed files."""
    try:
        done = subprocess.run(["git", "-C", str(repo), "config", "--no-includes", "--show-scope", "--list", "-z"], capture_output=True, text=True, errors="replace", timeout=8, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return True
    if done.returncode:
        return True
    words = done.stdout.split("\0")
    own = [entry.partition("\n") for scope, entry in zip(words[::2], words[1::2]) if scope in ("local", "worktree")]
    return any(_RUNS.match(name) and _LFS.get(name.lower()) != value for name, _, value in own)


def changed_files(repo: str | Path, timeout: int = 10) -> int | None:
    """How many files of a repository are not committed. None when git would start something for it, or did not answer."""
    if git_runs_programs(repo):
        return None
    try:
        # Without git-lfs: it would put a changed file in its own store while git only compares. And without programs that somebody set up for all projects.
        names = subprocess.run(["git", "-C", str(repo), "config", "--includes", "--list", "--name-only", "-z"], capture_output=True, text=True, errors="replace", timeout=8, stdin=subprocess.DEVNULL)
        if names.returncode:
            return None
        off = [x for name in dict.fromkeys(names.stdout.split("\0")) if re.fullmatch(r"(?is)filter\..*\.(clean|smudge|process|required)", name) for x in ("-c", f"{name}={'false' if name.lower().endswith('.required') else ''}")]
        done = subprocess.run(["git", "--no-optional-locks", "-c", "core.fsmonitor=false", *off, "-c", "filter.lfs.clean=", "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false", "-C", str(repo), "status", "--porcelain", "--ignore-submodules=dirty"], capture_output=True, text=True, errors="replace", timeout=timeout, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    count = sum(1 for line in done.stdout.splitlines() if line.strip())
    return None if done.returncode or not count and os.path.exists(os.path.join(repo, ".gitmodules")) else count          # what changed inside a project within the project was not looked at


def trusted(program: str | Path) -> bool:
    """Whether a program was put where installers put them, so that asking it for its version is safe. Not something in a project, a cache or the data of an app."""
    real, home = os.path.realpath(program), str(Path.home())
    try:
        info = os.stat(real)
    except OSError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o002:
        return False
    if real.startswith(("/opt/homebrew/", "/usr/", "/bin/", "/sbin/", "/System/", "/Applications/", "/Library/", "/opt/")):
        return True
    places = (".local/share/", ".local/bin/", ".local/pipx/", ".cargo/bin/", ".rustup/toolchains/", ".bun/bin/", ".deno/bin/", ".opencode/bin/", ".grok/", ".codex/packages/", ".codegraph/versions/", ".t3/runtime/", ".t3/bin/", ".android/bin/", ".docker/bin/", ".docker/cli-plugins/", "go/bin/", "bin/", "Applications/", "Library/Android/sdk/", "Library/pnpm/", ".dotnet/", ".lmstudio/bin/", ".antigravity/", ".gemini/", "Library/Application Support/Claude/claude-code/")
    return real.startswith(tuple(f"{home}/{p}" for p in places)) and not _in_project(os.path.dirname(real))


def may_start(program: str, path: str | None = None) -> str | None:
    """Where the program is that would answer, when it may be started. None when it is not there. Raises PermissionError for one from a place where anybody or any project can put it."""
    found = program if "/" in program else shutil.which(program, path=path)
    if not found or not os.path.lexists(found):
        return None
    if os.path.realpath(found) != os.path.realpath(sys.executable) and not trusted(found):
        raise PermissionError(errno.EPERM, "not started, because it is not where installers put programs", found)
    return found


def may_ask(argv: list[Any] | tuple[Any, ...], cwd: Any = None) -> None:
    """Raises PermissionError for a question that another computer, or a plugin of somebody's own, would answer, or that could download files."""
    name, words = os.path.basename(os.fspath(argv[0])), [str(w) for w in argv[1:]]
    if name == "docker" and words and words[0] not in ("--version", "-v"):
        if not _docker_is_here():
            raise PermissionError(errno.EPERM, "not asked, because docker is set to another computer", name)
        if words[0] not in _LOCAL_DOCKER and (other := _docker_plugin()):
            raise PermissionError(errno.EPERM, "not asked, because docker would start a plugin that no installer put there", other)
        if words[0] == "buildx" and _builds_elsewhere():
            raise PermissionError(errno.EPERM, "not asked, because docker would ask another computer as well", name)
    if name == "tshark" and "-G" in words and any(os.path.lexists(os.path.expanduser(p)) for p in ("~/.local/lib/wireshark/plugins", "~/.config/wireshark/plugins", "~/.config/wireshark/init.lua", "~/.wireshark/plugins", "~/.wireshark/init.lua")):
        raise PermissionError(errno.EPERM, "not asked, because it would load plugins of your own", name)
    if _guarded is False and sys.platform == "darwin":
        places = [str(cwd)] if cwd else []
        places += [words[n + 1] for n, w in enumerate(words[:-1]) if w == "-C"]
        if any(re.match(rf"{re.escape(str(Path.home()))}/(Desktop|Documents|Library/Mobile Documents)(/|$)", os.path.abspath(p)) for p in places):
            raise PermissionError(errno.EPERM, "not started, because macOS would download files from iCloud for it", places[0])


def _docker_settings() -> dict[str, Any]:
    with open(os.path.expanduser("~/.docker/config.json"), encoding="utf-8") as file:
        data = json.load(file)
    return data if isinstance(data, dict) else {}


def _docker_host(context: str) -> str:
    with open(os.path.expanduser(f"~/.docker/contexts/meta/{context}/meta.json"), encoding="utf-8") as file:
        return str(json.load(file)["Endpoints"]["docker"]["Host"])


def _builds_elsewhere() -> bool:
    """Whether docker knows another computer to build on, or any other one at all. `buildx ls` asks all of them how they are."""
    if os.environ.get("BUILDX_CONFIG"):                      # its builders are written down somewhere else than what is looked at here
        return True
    try:
        contexts = os.path.expanduser("~/.docker/contexts/meta")
        if any(not _docker_host(name).startswith("unix://") for name in (os.listdir(contexts) if os.path.isdir(contexts) else ()) if not name.startswith(".")):
            return True
        builders = os.path.expanduser("~/.docker/buildx/instances")
        for name in os.listdir(builders) if os.path.isdir(builders) else ():
            with open(os.path.join(builders, name), encoding="utf-8") as file:
                if any(re.match(r"(?!unix:)\w[\w+.-]*://", str(node.get("Endpoint"))) for node in json.load(file).get("Nodes") or []):
                    return True
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return True
    return False


def _docker_is_here() -> bool:
    """Whether docker talks to this Mac. It can be set to another computer, and then its answers are not about this one."""
    if os.environ.get("DOCKER_CONFIG"):                      # its settings are somewhere else than the ones that are looked at here
        return False
    if not os.environ.get("DOCKER_CONTEXT") and (host := os.environ.get("DOCKER_HOST")):          # a context counts first
        return host.startswith("unix://")
    try:
        name = os.environ.get("DOCKER_CONTEXT") or _docker_settings().get("currentContext") or "default"
        return name == "default" or _docker_host(hashlib.sha256(str(name).encode()).hexdigest()).startswith("unix://")
    except FileNotFoundError:
        return True                                          # no settings, so it is the one that is here
    except (OSError, ValueError, KeyError, TypeError):
        return False


def _docker_plugin() -> str | None:
    """A docker plugin that is not from an installer. Docker starts all of them to ask what they are."""
    try:
        more = _docker_settings().get("cliPluginsExtraDirs") or []
    except (OSError, ValueError):
        more = []
    for folder in (os.path.expanduser("~/.docker/cli-plugins"), *map(str, more)):
        for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else ():
            file = os.path.join(folder, name)
            if name.startswith("docker-") and os.path.exists(file) and not (trusted(file) and os.path.realpath(file).startswith(("/Applications/", "/opt/homebrew/", "/usr/", "/Library/"))):          # a copy of your own can lie in that folder as well
                return file
    return None


def package_versions(venv: str | Path) -> dict[str, str]:
    """The packages of a Python environment, read from their own notes. Its Python is not started."""
    out: dict[str, str] = {}
    for info in Path(venv).glob("lib/python*/site-packages/*.dist-info"):
        name, _, version = info.name.removesuffix(".dist-info").rpartition("-")
        if name:
            out[name] = version
    return out


def shell_path(tilde: str) -> str:
    """A path for a command that somebody copies. A quoted ~ is not the home folder but a folder that is called ~."""
    import shlex
    return f"~/{shlex.quote(tilde[2:])}" if tilde.startswith("~/") else shlex.quote(tilde)
