"""Every way software gets onto this Mac: the installers themselves, the languages they need, and what each one brought in."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any

from . import clitools, guard, scan_tools, system
from .paths import P, inside, private_dir, write_private
from .scan_ai import iso

# id: (name, command, what it is in plain words)
METHODS: dict[str, tuple[str, str, str]] = {
    "brew": ("Homebrew", "brew", "The main installer for command-line tools on a Mac. Most of the other installers here came from it."),
    "cask": ("Homebrew casks", "brew", "The same Homebrew, used for whole apps and fonts instead of command-line tools."),
    "mas": ("Mac App Store", "mas", "Apps from Apple’s store. The mas command lists and updates them without opening the store."),
    "npm": ("npm", "npm", "Installs tools written in JavaScript. It comes with Node."),
    "npx": ("npx", "npx", "Runs a JavaScript tool without installing it. It keeps a downloaded copy for next time. Many MCP servers start this way."),
    "pnpm": ("pnpm", "pnpm", "Does the same as npm, but shares files between projects to save space. Some projects ask for it."),
    "yarn": ("Yarn", "yarn", "Another alternative to npm that some projects ask for."),
    "bun": ("Bun", "bun", "A faster alternative to Node and npm in one program."),
    "deno": ("Deno", "deno", "Another program that runs JavaScript, with its own installer."),
    "uv": ("uv", "uv", "Installs tools written in Python, each in a space of its own so they can’t break each other. The safest choice for Python tools."),
    "pipx": ("pipx", "pipx", "Does the same as uv for Python tools. An older program."),
    "pip": ("pip", "pip3", "Python’s own installer. It puts packages into one copy of Python, where they can get in each other’s way, so uv is the better choice for tools."),
    "conda": ("Conda", "conda", "Installs Python and scientific packages in separate environments."),
    "cargo": ("Cargo", "cargo", "Installs tools written in Rust. It builds them on your Mac, so installing takes a while."),
    "rustup": ("rustup", "rustup", "Installs and updates Rust itself."),
    "go": ("Go", "go", "Builds and installs tools written in Go."),
    "dotnet": (".NET tools", "dotnet", "Installs tools written for Microsoft’s .NET."),
    "gem": ("RubyGems", "gem", "Installs tools written in Ruby. The copy here belongs to macOS."),
    "composer": ("Composer", "composer", "Installs PHP packages."),
    "mise": ("mise", "mise", "Keeps several versions of Node, Python and others side by side."),
    "asdf": ("asdf", "asdf", "Keeps several versions of Node, Python and others side by side."),
    "nvm": ("nvm", "nvm", "Keeps several versions of Node side by side."),
    "volta": ("Volta", "volta", "Keeps several versions of Node side by side."),
    "port": ("MacPorts", "port", "An alternative to Homebrew."),
    "nix": ("Nix", "nix", "An alternative to Homebrew."),
}
if system.LINUX:
    _own = {
        "apt": ("apt", "apt-get", "Ubuntu’s own installer. It looks after Ubuntu itself and most programs on it. Changes need your password."),
        "snap": ("Snap", "snap", "Apps from Ubuntu’s App Center, each kept apart from the rest. They update by themselves."),
        "flatpak": ("Flatpak", "flatpak", "Apps from Flathub, another app store, each kept apart from the rest."),
        "appimage": ("AppImage", "", "Apps that are one downloaded file. Nothing installs or updates them, so you replace the file yourself."),
    }
    METHODS = _own | {k: v for k, v in METHODS.items() if k not in ("mas", "port")}
    METHODS |= {"brew": ("Homebrew", "brew", "An extra installer for command-line tools. It came from the Mac and also works on Ubuntu."),
                "cargo": ("Cargo", "cargo", "Installs tools written in Rust. It builds them on this computer, so installing takes a while."),
                "gem": ("RubyGems", "gem", "Installs tools written in Ruby.")}
LANGUAGES = {
    "node": ("Node", "Runs JavaScript tools, including npm and many MCP servers"), "python3": ("Python", "Runs Python tools, including this panel"),
    "ruby": ("Ruby", "Runs Ruby tools"), "go": ("Go", "Builds Go tools"), "rustc": ("Rust", "Builds Rust tools"), "java": ("Java", "Runs Java programs"),
    "dotnet": (".NET", "Runs .NET tools"), "php": ("PHP", "Runs PHP programs"), "bun": ("Bun", "Runs JavaScript tools"), "deno": ("Deno", "Runs JavaScript tools"),
}
UNSURE = "not checked"          # a program nobody is known to have installed is listed, but not started to ask for its version
_VERSION = re.compile(r"\d+(?:\.\d+)+[\w.+-]*")


def _say(program: str, *args: str, timeout: int = 20) -> str:
    try:
        done = subprocess.run([program, *args], capture_output=True, text=True, timeout=timeout, env=scan_tools.env(), stdin=subprocess.DEVNULL, cwd=P.home)
    except (OSError, subprocess.SubprocessError):
        return ""
    return (done.stdout or done.stderr) if done.returncode == 0 else ""


def _version(program: str) -> str | None:
    if not clitools.installed(program) and not (os.path.basename(program) in clitools.KNOWN and clitools._program(Path(program), os.path.realpath(program))):
        return clitools._number(os.path.realpath(program)) or UNSURE
    found = _VERSION.search(_say(program, "version" if os.path.basename(program) == "go" else "--version", timeout=8 if system.LINUX else 20))
    return found.group(0) if found else None


def terminal_path() -> list[str]:
    """The folders a new Terminal window looks in, in order.

    Only opening one tells, and that runs what somebody has put in its startup files. So it is done once, and again only after those files changed."""
    here = scan_tools.env()["PATH"].split(":")
    if not P.real_home:
        return system.login_path() or here if system.LINUX else list(dict.fromkeys(here))
    file, stamp = P.state / "terminal-path.json", _startup_files()
    try:
        kept = json.loads(file.read_text(encoding="utf-8"))
        if kept["stamp"] == stamp and isinstance(kept["path"], list):
            return [str(f) for f in kept["path"]]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    if system.LINUX:
        found = system.login_path()
    else:
        match = re.search(r"@@(.*?)@@", _say("/bin/zsh", "-lic", 'print -r -- "@@$PATH@@"', timeout=15))
        found = match.group(1).split(":") if match else []
    if not found:
        return list(dict.fromkeys(here))
    found = list(dict.fromkeys(found))
    private_dir(P.state)
    write_private(file, json.dumps({"stamp": stamp, "path": found}))
    return found


def _startup_files() -> list[list[Any]]:
    out: list[list[Any]] = [[os.environ.get("SHELL")]]
    for name in ("~/.nvm/alias/default", "~/.config/nvm/alias/default", "~/.local/share/fnm/aliases/default", "~/Library/Application Support/fnm/aliases/default", "~/.pyenv/version", "~/.rbenv/version", "~/.tool-versions", "~/.config/mise/config.toml", "~/.volta/tools/user/platform.json",          # which version a new window starts with
                 "/etc/zshenv", "/etc/zprofile", "/etc/zshrc", "/etc/paths", "/etc/paths.d", "/etc/profile", "/etc/profile.d", "/etc/bash.bashrc", "/etc/environment", *(f"~/{f}" for f in (".zshenv", ".zprofile", ".zshrc", ".zlogin", ".profile", ".bash_profile", ".bash_login", ".bashrc", ".config/zsh"))):
        try:
            info = os.stat(P.expand(name) if name.startswith("~") else name)
            out.append([name, info.st_mtime_ns, info.st_size])
        except OSError:
            continue
    return out


def owner(path: str, tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Who put this program here, and the panel's item for it, if there is one."""
    real = os.path.realpath(path)
    if match := re.search(r"/Cellar/([^/]+)/", real):
        tool = next((t for t in tools if t["manager"] == "brew" and t["name"] == match.group(1)), None)
        return {"by": f"Homebrew ({match.group(1)})", "place": tool and tool["id"]}
    if match := re.search(r"/lib/node_modules/((?:@[^/]+/)?[^/]+)/", real):
        tool = next((t for t in tools if t["manager"] == "npm" and t["name"] == match.group(1)), None)
        return {"by": "npm", "place": tool and tool["id"]}
    if system.LINUX and (found := _package_of(path, real)):
        tool = next((t for t in tools if t["manager"] == "apt" and t["ref"] == found), None)
        return {"by": f"apt ({found})", "place": tool and tool["id"], **({} if tool else {"note": "Part of Ubuntu, which updates it."})}
    if system.LINUX and path.startswith("/snap/"):
        tool = next((t for t in tools if t["manager"] == "snap" and os.path.basename(path).split(".")[0] == t["ref"]), None)
        return {"by": "Snap", "place": tool and tool["id"]}
    if not system.LINUX and real.startswith(("/usr/bin", "/System", "/bin", "/Library/Developer", "/Applications/Xcode")):
        return {"by": "macOS", "place": None, "note": "Part of macOS. It updates with macOS, and nothing else should change it."}
    if inside(real, P.expand(".local/share/uv/python")):
        return {"by": "uv", "place": None, "note": "uv downloaded this for the tools that need it, and replaces it by itself."}
    tool = next((t for t in tools if t["manager"] == "cli" and os.path.realpath(t["path"]) == real), None)
    return {"by": "Its own installer", "place": tool and tool["id"]}


def _package_of(*paths: str) -> str | None:
    """The Ubuntu package a program belongs to. Some packages still list /bin/x for what is now /usr/bin/x."""
    from . import linuxapps
    here = [p for p in paths if p.startswith(("/usr/", "/bin/", "/opt/")) and not p.startswith("/usr/local/")]
    return next(iter(linuxapps.owners(list(dict.fromkeys([*here, *(p[4:] for p in here if p.startswith("/usr/bin/")), *("/usr" + p for p in here if p.startswith("/bin/"))]))).values()), None)


def methods(tools: list[dict[str, Any]], path: list[str]) -> list[dict[str, Any]]:
    def one(entry: tuple[str, tuple[str, str, str]]) -> dict[str, Any] | None:
        method, (name, command, about) = entry
        if method == "appimage":
            mine = [t for t in tools if t["manager"] == method]
            return {"id": method, "name": name, "about": about, "path": "", "version": None, "count": len(mine), "by": "You", "place": None, "note": "There is no program to update."} if mine else None
        program = next((str(Path(f) / command) for f in path if os.access(Path(f) / command, os.X_OK)), None) or scan_tools.which(command)
        if not program:
            return None
        mine = [t for t in tools if t["manager"] == method]
        out = {"id": method, "name": name, "about": about, "path": P.tilde(program), "version": _version(program), "count": len(mine), **owner(program, tools)}
        if method == "brew":
            out |= {"by": "Its own installer", "note": "It updates itself whenever it is used."}
        elif method == "cask":
            out |= {"by": "Homebrew", "note": "Part of Homebrew."}
        elif method in ("apt", "snap"):
            out |= {"by": "Ubuntu", "note": "Part of Ubuntu, which updates it."}
        elif method == "npx":
            out |= {"by": "npm", "note": "Part of npm, so it updates with npm."}
        elif method == "pip":
            out["note"] = "Each copy of Python has its own pip. The packages are listed below, by copy."
        elif method == "go":
            out["count"] = sum(1 for t in tools if t["via"] == "Built with go install")
        return out
    with ThreadPoolExecutor(6) as pool:
        return [m for m in pool.map(one, METHODS.items()) if m]


def languages(tools: list[dict[str, Any]], path: list[str]) -> list[dict[str, Any]]:
    """Every copy of each language, and which one Terminal uses."""
    extra = {
        "node": ["/opt/homebrew/opt/node/bin/node", "/opt/homebrew/opt/node@*/bin/node", "~/.nvm/versions/node/*/bin/node", "~/.volta/tools/image/node/*/bin/node", "~/.local/share/mise/installs/node/*/bin/node"],
        "python3": ["/opt/homebrew/opt/python@*/bin/python3.*[0-9]", "~/.local/share/uv/python/cpython-*/bin/python3", "/Library/Frameworks/Python.framework/Versions/*/bin/python3", "~/.pyenv/versions/*/bin/python3"],
        "java": ["/Library/Java/JavaVirtualMachines/*/Contents/Home/bin/java"], "ruby": ["/opt/homebrew/opt/ruby/bin/ruby"], "go": ["/opt/homebrew/opt/go/bin/go"],
        "php": ["/opt/homebrew/opt/php/bin/php"], "dotnet": ["/usr/local/share/dotnet/dotnet"],
    }
    if system.LINUX:
        extra = {"node": ["~/.nvm/versions/node/*/bin/node", "~/.volta/tools/image/node/*/bin/node", "~/.local/share/mise/installs/node/*/bin/node", "~/.local/share/fnm/node-versions/*/installation/bin/node"],
                 "python3": ["/usr/bin/python3.*[0-9]", "~/.local/share/uv/python/cpython-*/bin/python3", "~/.pyenv/versions/*/bin/python3"], "java": ["/usr/lib/jvm/*/bin/java"], "go": ["/usr/local/go/bin/go"], "dotnet": ["/usr/lib/dotnet/dotnet", "~/.dotnet/dotnet"]}
    jobs = []
    for command, (name, about) in LANGUAGES.items():
        on_path = [str(Path(f) / command) for f in path if os.access(Path(f) / command, os.X_OK)]
        if command == "java" and not system.LINUX:                      # macOS's own java only hands over to one of the real ones
            on_path = [str(g) for g in _glob(extra["java"][0])][-1:]
        copies: dict[str, str] = {}
        for found in [*on_path, *(str(g) for pattern in extra.get(command, ()) for g in _glob(pattern))]:
            copies.setdefault(os.path.realpath(found), found)
        jobs += [(command, name, about, real, shown, bool(on_path) and real == os.path.realpath(on_path[0])) for real, shown in copies.items()]
    with ThreadPoolExecutor(6) as pool:
        versions = list(pool.map(lambda j: _version(j[4]), jobs))
    out: dict[str, dict[str, Any]] = {}
    for (command, name, about, _, shown, active), version in zip(jobs, versions):
        if version:                                # macOS has stand-ins, such as /usr/bin/java, that only offer to install the real thing
            who = owner(shown, tools)
            tool = next((t for t in tools if t["id"] == who["place"]), {})
            out.setdefault(command, {"id": command, "name": name, "about": about, "copies": []})["copies"].append(
                {"path": P.tilde(shown), "version": version, "active": active, "needed_by": tool.get("needed_by") or [], **who})
    return list(out.values())


def _glob(pattern: str) -> list[Path]:
    base = P.expand(pattern[: pattern.index("*")].rpartition("/")[0]) if "*" in pattern else P.expand(pattern)
    if "*" not in pattern:
        return [base] if base.exists() else []
    rest = pattern[pattern[: pattern.index("*")].rindex("/") + 1:]
    return sorted(p for p in base.glob(rest) if os.access(p, os.X_OK) and not p.name.endswith("-config")) if base.is_dir() else []


def npx_downloads() -> list[dict[str, Any]]:
    out = []
    for folder in sorted(P.expand(".npm/_npx").glob("*")):
        try:
            names = list(json.loads((folder / "package.json").read_text()).get("dependencies") or {})
        except (OSError, ValueError):
            continue
        for name in names[:1]:
            try:
                version = json.loads((folder / "node_modules" / name / "package.json").read_text()).get("version")
            except (OSError, ValueError):
                version = None
            stamp = max((p.stat().st_mtime for p in (folder / "package-lock.json", folder / "node_modules/.package-lock.json", folder) if p.exists()), default=0)
            out.append({"id": folder.name, "name": name, "also": names[1:], "version": version, "size": _size(folder), "date": iso(stamp), "lock": guard.lock_reason(*names)})
    return sorted(out, key=lambda d: -d["size"])


def _size(folder: Path) -> int:
    text = _say("/usr/bin/du", "-sk", str(folder), timeout=60)
    return int(text.split()[0]) * 1024 if text[:1].isdigit() else 0


def pip_packages() -> list[dict[str, Any]]:
    """Packages inside each copy of Python that is shared by the whole Mac, and who put them there."""
    out = []
    places = [(s, f"Homebrew’s Python {s.parent.name.removeprefix('python')}", "Homebrew") for s in _glob(f"{system.BREW}/lib/python3.*/site-packages")] if P.real_home else []
    places += [(s, f"macOS’s Python {s.parts[-4]}, your own packages", "you") for s in sorted(P.expand("Library/Python").glob("3.*/lib/python/site-packages"))]
    places += [(s, f"Python {s.parent.name.removeprefix('python')}, your own packages", "you") for s in sorted(P.expand(".local/lib").glob("python3.*/site-packages"))]
    if system.LINUX and P.real_home:
        places += [(s, f"Python {s.parent.name.removeprefix('python')}, for every account", "root") for s in sorted(Path("/usr/local/lib").glob("python3.*/dist-packages"))]
    for site, name, who in places:
        rows = []
        for info in sorted(site.glob("*.dist-info")):
            meta = scan_tools.dist_info(info)
            try:
                installer = (info / "INSTALLER").read_text().strip()
            except OSError:
                installer = ""
            from_brew = who == "Homebrew" and (info.is_symlink() or "/Cellar/" in os.path.realpath(info) or installer == "brew" or info.name.split("-")[0].lower() in ("pip", "wheel", "setuptools"))
            package = meta.get("name") or info.name.split("-")[0]
            python = site.parent.name if who == "Homebrew" else None
            number = next((p.removeprefix("python") for p in reversed(site.parts) if re.fullmatch(r"(python)?3\.\d+", p)), "")
            policy = guard.policy(f"python-pip:{python.replace('python', 'python@') if python else f'user-{number}'}:{package}", package, "python-pip", P.tilde(site))
            lock = "Homebrew put it here for its own tools, and updates it with them" if from_brew else guard.lock_reason(package, policy_name=policy)
            if who == "root":
                lock = f"It was installed for every account, so this needs your password. In Terminal: sudo pip uninstall {package}"
            rows.append({"name": package, "version": meta.get("version"), "by": "Homebrew" if from_brew else installer or "pip", "lock": lock})
        if rows:
            out.append({"id": P.tilde(site), "name": name, "python": python_for(site), "packages": rows})
    return out


def python_for(site: Path) -> str | None:
    """The program whose pip looks after this folder."""
    version = next((p.removeprefix("python") for p in reversed(site.parts) if re.fullmatch(r"(python)?3\.\d+", p)), None)
    if system.LINUX and inside(site, P.home):
        python = next((p for p in (f"/usr/bin/python{version}", scan_tools.which(f"python{version}")) if p and os.path.exists(p)), None)
        return python if python and _say(python, "-m", "pip", "--version") else None
    if str(site).startswith(f"{system.BREW}/"):
        return next((p for p in (f"{system.BREW}/bin/python{version}",) if os.path.exists(p)), None)
    if "Library/Python" in str(site):                    # only the Python these packages were made for: another version would put its own somewhere else
        return next((p for p in (f"{system.BREW}/bin/python{version}", "/usr/bin/python3") if os.path.exists(p) and _say(p, "-c", "import sys; print('%d.%d' % sys.version_info[:2])").strip() == version), None)
    return None


def scan(tools: list[dict[str, Any]]) -> dict[str, Any]:
    path = terminal_path()
    out = {"methods": methods(tools, path), "languages": languages(tools, path), "npx": npx_downloads(), "pip": pip_packages()}
    if system.LINUX:
        from . import linuxapps
        out["ubuntu"] = linuxapps.rest(tools)
    return out
