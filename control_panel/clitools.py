"""Commands that no package manager installed: from a maker's own installer, inside an app, or put there by hand.

Finds them in every folder a Terminal looks in, works out which ones belong together, and knows for a number of tools how they are updated.
Reading names and links is all it does for most of them; only tools on the list below are asked for their version.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
from tempfile import TemporaryDirectory
from typing import Any

from . import system
from .paths import P, inside, private_dir, read_text, write_private


@dataclass(frozen=True)
class Known:
    title: str
    about: str
    commands: tuple[str, ...]                            # the first one is what the tool is called in a Terminal
    url: str
    newest: tuple[str, ...] = ()                         # where the newest version can be looked up: ("npm", package), ("github", owner/name), ("pypi", package) or ("ask", words that only look)
    update: tuple[str, ...] = ()                         # its own words for updating itself
    exact: tuple[str, ...] = ()                          # the words before a version number, to go back to that version
    home: tuple[str, ...] = ()                           # its program files in the home folder. Settings and data are somewhere else and stay
    data: str = ""                                       # where those are
    uninstall: str = ""                                  # its own way to uninstall, for when it runs in the background


KNOWN: dict[str, Known] = {k.commands[0]: k for k in (
    Known("Claude Code", "Anthropic’s coding agent for the Terminal", ("claude",), "https://claude.com/claude-code", ("npm", "@anthropic-ai/claude-code"), ("update",), ("install",), (".local/share/claude/versions",), "~/.claude"),
    Known("Codex", "OpenAI’s coding agent for the Terminal", ("codex", "codex-code-mode-host"), "https://github.com/openai/codex", ("npm", "@openai/codex"), ("update",), (), (".codex/packages/standalone",), "~/.codex"),
    Known("OpenCode", "Open-source coding agent for the Terminal", ("opencode", "opencode2"), "https://opencode.ai", ("github", "anomalyco/opencode"), ("upgrade",), ("upgrade",), (), "~/.config/opencode and ~/.local/share/opencode"),
    Known("T3 Code", "Runs coding agents for the T3 Code app, and works on its own too", ("t3",), "https://github.com/pingdotgg/t3code", ("npm", "t3"), ("update", "--yes"), ("update", "--yes", "--allow-downgrade"), (".t3/runtime/versions",), "~/.t3", "t3 uninstall"),
    Known("Herdr Core", "Keeps the terminals of the Herdr app running", ("herdr-core", "hc"), "https://herdr.dev", (), ("update",), ("update", "--force", "--version"), (".local/share/herdr-core",), "~/.config/herdr-app"),
    Known("Grok Build", "xAI’s coding agent for the Terminal", ("grok", "gork"), "https://x.ai", ("ask", "update", "--check", "--json"), ("update",), ("update", "--version"), (".grok/downloads", ".grok/bin"), "~/.grok"),
    Known("Cursor Agent", "Cursor’s coding agent for the Terminal", ("cursor-agent", "agent"), "https://cursor.com/cli", (), ("update",), (), (".local/share/cursor-agent",), "~/.cursor"),
    Known("Antigravity", "Google’s coding agent for the Terminal", ("agy",), "https://antigravity.google", (), ("update",), (), (), "~/.gemini"),
    Known("Perplexity", "Perplexity’s assistant for the Terminal", ("perplexity",), "https://www.perplexity.ai", ("ask", "update", "--check", "--json"), ("update", "--non-interactive"), (), (".local/share/perplexity/cli",), "~/.config/perplexity"),
    Known("CodeGraph", "Maps the code of a project so AI apps find their way in it", ("codegraph",), "https://github.com/colbymchenry/codegraph", ("npm", "@colbymchenry/codegraph"), ("upgrade",), ("upgrade",), (".codegraph/versions", ".codegraph/current"), "~/.codegraph", "codegraph uninstall"),
    Known("Terminal Browser", "A web browser that AI apps can use from the Terminal", ("terminal-browser",), "", (), ("upgrade",), (), (".local/share/terminal-browser/app",), "~/.local/share/terminal-browser"),
    Known("uv", "Installs Python, and tools and packages for it", ("uv", "uvx", "uvw"), "https://docs.astral.sh/uv/", ("pypi", "uv"), ("self", "update"), ("self", "update"), (), "~/.local/share/uv"),
    Known("Bun", "Runs JavaScript and installs packages for it", ("bun", "bunx"), "https://bun.sh", ("npm", "bun"), ("upgrade",), (), (), "~/.bun"),
    Known("Deno", "Runs JavaScript and TypeScript", ("deno", "dx"), "https://deno.com", ("npm", "deno"), ("upgrade",), ("upgrade",), (), "~/.deno"),
    Known("Rust", "The Rust language, kept up to date by rustup", ("rustup", "cargo", "rustc", "rustdoc", "rustfmt", "cargo-fmt", "cargo-clippy", "clippy-driver", "cargo-miri", "rust-analyzer", "rust-gdb", "rust-gdbgui", "rust-lldb"), "https://rustup.rs", (), ("update",), (), (), "~/.rustup", "rustup self uninstall"),
    Known("AWS CLI", "Works with Amazon Web Services", ("aws", "aws_completer"), "https://aws.amazon.com/cli/", (), (), (), (".local/share/aws-cli",), "~/.aws"),
    Known("Amp", "Coding agent for the Terminal", ("amp",), "https://ampcode.com", (), ("update",), (), (), "~/.config/amp"),
    Known("Goose", "Open-source AI agent for the Terminal", ("goose",), "https://block.github.io/goose/", (), ("update",), (), (), "~/.config/goose"),
)}
# What some other commands are. The panel can't update these.
ABOUT = {
    "docker": ("Docker", "Runs programs in containers", "https://www.docker.com"), "github": ("", "Opens a folder in GitHub Desktop", ""), "tailscale": ("Tailscale", "Controls the Tailscale network of this computer", "https://tailscale.com"),
    "mysqlsh": ("MySQL Shell", "Works with MySQL databases", "https://dev.mysql.com/doc/mysql-shell/"), "hopper": ("Hopper", "Opens a program in the Hopper disassembler", "https://www.hopperapp.com"), "bumblebee": ("Bumblebee", "Perplexity’s tool that looks for harmful packages", "https://github.com/perplexityai/bumblebee"),
    "hcli": ("Hex-Rays CLI", "Manages IDA and its plugins", "https://hcli.docs.hex-rays.com"), "cursor": ("Cursor", "Opens a folder in Cursor", "https://cursor.com"), "code": ("Visual Studio Code", "Opens a folder in Visual Studio Code", "https://code.visualstudio.com"), "dotnet": (".NET", "Builds and runs .NET programs", "https://dotnet.microsoft.com"),
    "gcloud": ("Google Cloud CLI", "Works with Google Cloud", "https://cloud.google.com/cli"), "conda": ("Conda", "Installs Python and packages for it", "https://conda.org"), "kubectl": ("kubectl", "Controls Kubernetes", "https://kubernetes.io"), "brew": ("Homebrew", "Installs tools and apps", "https://brew.sh"),
}
# Those of them that only answer when they are asked for their version, and do nothing else.
_SAY = {"mysqlsh", "bumblebee", "hcli", "dotnet", "brew"}
_OWN = ("/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/games", "/usr/local/games", "/snap/bin", "/var/lib", "/System", "/Library/Apple", "/usr/lib")      # part of the system, or listed elsewhere
MORE = (".local/bin", "bin", ".cargo/bin", "go/bin", ".bun/bin", ".deno/bin", ".opencode/bin", ".grok/bin", ".docker/bin", ".composer/vendor/bin", ".krew/bin", ".lmstudio/bin", ".volta/bin")
_SHARES = {"uv", "pipx", "mise", "rtx", "asdf", "fnm", "nvm", "pnpm", "claude", "cursor-agent", "virtualenv", "pypoetry", "coursier", "sdkman", "volta", "rustup", "cargo", "bun", "deno", "dotnet", "go", "ghcup", "swiftly", "opam"}
_VERSIONS = re.compile(r"^(versions?|releases?|downloads?)$")
_NUMBER = re.compile(r"(?<![\w.])v?(\d+(?:\.\d+)+(?:[-+.][0-9A-Za-z]+)*)")


def folders(path: list[str]) -> list[Path]:
    """Every folder a Terminal looks in, and the usual ones that may not be set up there."""
    out = []
    for folder in [*path, f"{system.BREW}/bin", "/usr/local/bin", "/usr/local/sbin", *(str(P.expand(m)) for m in MORE)]:
        place = Path(os.path.normpath(P.expand(folder) if folder.startswith("~") else folder))
        if place.is_absolute() and not any(inside(place, o) for o in _OWN) and "/.claude/" not in f"{place}/" and place not in out and place.is_dir():
            out.append(place)
    return out


def target(entry: Path) -> str:
    """The program a command really starts. Some installers write a tiny script that only starts something else."""
    real = os.path.realpath(entry)
    try:
        if os.path.getsize(real) > 2000:
            return real
    except OSError:
        return real
    text = read_text(real, 2000) or ""
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if text.startswith("#!") and lines and all(re.fullmatch(r"""set -\w+|(?:export )?[A-Za-z_]\w*=(?:"[^"`(]*"|'[^']*'|[^\s`();|&"'<>]*)""", line) for line in lines[:-1]):          # a script that does something first is a program of its own
        match = re.fullmatch(r"""(?:exec\s+)?["']?(\$\(dirname "\$0"\)/[^"'\s]+|/[^"'\n$]+?)["']?\s+"\$@\"""", lines[-1])
        if match:
            other = match[1].replace('$(dirname "$0")', os.path.dirname(real))
            return os.path.realpath(other)
    return real


def installed(program: str | Path) -> bool:
    """Whether an installer put a program there. Only then is it started to ask for its version: a script of your own can have the name of a tool, and do its work when it is started."""
    real = os.path.realpath(program)
    if inside(real, P.home):
        share = re.match(r"\.local/share/([^/]+)/", real[len(str(P.home)) + 1:])          # anybody can make a folder there, so only the ones that installers are known to make
        return bool(share and (share[1] in _SHARES or f".local/share/{share[1]}" in {h for k in KNOWN.values() for h in k.home})) or any(inside(real, P.expand(f)) for f in (".local/pipx", ".nvm/versions", ".volta", ".pyenv/versions", ".rbenv/versions", ".rustup/toolchains", ".cargo/bin", ".bun/bin", ".deno/bin", ".dotnet", ".sdkman/candidates", ".asdf/installs", "Library/pnpm", "Library/Application Support/fnm", "Applications"))
    return real.startswith((f"{system.BREW}/", "/usr/", "/bin/", "/sbin/", "/snap/", "/opt/", "/nix/", "/Library/", "/Applications/", "/System/", "/private/var/select/"))


def root_of(real: str) -> str | None:
    """The folder with a tool's program files, when it is laid out by version: …/versions/1.2/tool."""
    parts = real.split("/")
    for n, part in enumerate(parts[:-1]):
        if _VERSIONS.match(part) and inside(real, P.home):
            return "/".join(parts[:n + 1])
    match = re.match(r"(/usr/local|/opt)/([^/]+)/", real)
    return match[0].rstrip("/") if match and match[2] not in ("bin", "sbin", "lib", "share", "homebrew", "Cellar", "Caskroom") else None


def _program(entry: Path, real: str) -> bool:
    """Whether a command that only shares its name with a tool on the list can be that tool: not a script, and not something built with Go here."""
    if entry.parent == P.expand("go/bin"):
        return False
    try:
        with open(real, "rb") as handle:
            return handle.read(2) != b"#!"
    except OSError:
        return True


def _is_one(entry: Path, key: str) -> bool:
    """Whether a command with another name than the tool, such as uvx for uv, really is part of it. Something else can be called “agent” too."""
    main = entry.parent / key
    if entry.name == key:
        return True
    try:
        return main.exists() and (entry.name.startswith(key) or key == "rustup" or os.path.samefile(main, entry))
    except OSError:
        return False


def _belongs(entry: Path, real: str) -> tuple[str, str]:
    """(what kind of owner, which one). Commands with the same answer are one tool."""
    if app := re.match(r"((?:" + re.escape(str(P.home)) + r")?/Applications/(?:[^/]+/)?[^/]+\.app)/", real):
        return "app", app[1]
    if cask := re.search(r"/Caskroom/([^/]+)/", real):
        return "cask", cask[1]
    if support := re.match(re.escape(str(P.home)) + r"/Library/Application Support/([^/]+)/", real):
        return "support", support[1]
    if sdk := re.search(r"(.*/Android/[Ss]dk)/([^/]+)/", real):
        return "android", f"{sdk[1]}/{sdk[2]}"
    if manager := re.match(re.escape(str(P.home)) + r"/(?:.*/)?\.?(?:pyenv|rbenv|nodenv|goenv|plenv|phpenv|nvm|fvm|fnm|volta|mise)/", real):
        return "shims", manager[0].rstrip("/")
    if entry.parent.name == "shims":
        return "shims", str(entry.parent)
    known = next((k for k, tool in KNOWN.items() if any(inside(real, P.expand(h)) for h in tool.home)), None) or (next((k for k, tool in KNOWN.items() if entry.name in tool.commands and _is_one(entry, k)), None) if _program(entry, real) else None)
    if known and (inside(real, P.home) or known == "rustup") and (known != "rustup" or (entry.parent / "rustup").exists()):
        return "known", known
    if root := root_of(real):
        return "root", root
    if share := re.match(re.escape(str(P.home)) + r"/\.local/(?:share|opt)/([^/]+)/", real):
        return "share", share[0].rstrip("/")
    if inside(entry, system.BREW):
        with open(real, "rb") as handle:
            line = handle.readline(200)
        if python := re.search(rb"/python(3\.\d+)", line):
            return "python", python[1].decode()
    if inside(real, "/usr/local/share/dotnet") or entry.name in ("dotnet", "dnx"):
        return "root", "dotnet"
    return "file", str(entry)


def find(owned: set[str], path: list[str], apps: list[dict[str, Any]], casks: set[str]) -> list[dict[str, Any]]:
    """One row per tool, with every command it adds. `owned` and `casks` are what the package managers list themselves."""
    groups: dict[tuple[str, str], list[tuple[Path, str]]] = {}
    for folder in folders(path):
        try:
            entries = sorted(folder.iterdir())
        except OSError:
            continue
        for entry in entries:
            real = target(entry)
            if entry.name.startswith(".") or os.path.isdir(real) or (os.path.exists(real) and not os.access(entry, os.X_OK)) or str(entry) in owned:
                continue
            if re.search(r"/Applications/.*\.app/", real) is None and re.search(r"/(Cellar|node_modules|\.dotnet/tools)/", real):
                continue
            try:
                owner = _belongs(entry, real)
            except OSError:
                owner = ("file", str(entry))
            if owner[0] != "cask" or owner[1] not in casks:
                groups.setdefault(owner, []).append((entry, real))
    rows = [_row(kind, key, found, apps) for (kind, key), found in groups.items()]
    _versions([r for r in rows if r.get("real")])
    return rows


def _row(kind: str, key: str, found: list[tuple[Path, str]], apps: list[dict[str, Any]]) -> dict[str, Any]:
    first, real = found[0]
    names = sorted({e.name for e, _ in found})
    row: dict[str, Any] = {"name": first.name, "title": None, "desc": "", "url": None, "path": str(first), "bins": names, "places": [str(e) for e, _ in found], "root": None, "version": None, "lock": None, "ref": None, "link": os.path.realpath(first) if first.is_symlink() else None}
    app = None
    if kind in ("app", "cask", "support"):
        app = next((a for a in apps if (kind == "app" and a["path"] == key) or (kind == "cask" and a.get("ref") == key)), None)
        name = Path(key).stem if kind == "app" else app["name"] if app else key
        commands = f"{name} commands" if len(names) > 1 else first.name
        about = next((ABOUT[n][1] for n in names if n in ABOUT), "") if len(names) == 1 or name in ("Docker",) else ""
        row |= {"name": commands, "desc": about or f"Comes with the {name} app", "via": f"Added by the {name} app", "how": f"The {name} app", "version": (app or {}).get("version") or (_app_version(Path(key)) if kind == "app" else None), "owner": (app or {}).get("id"),
                "lock": f"It belongs to the {name} app. It is updated with that app, and goes when you uninstall it"}
        tool = KNOWN.get(first.name)
        if tool and kind == "support":
            row |= {"title": tool.title, "desc": tool.about, "url": tool.url, "version": _number(real)}
    elif kind == "android":
        part = Path(key)
        row |= {"name": f"Android {part.name}", "desc": "Google’s tools for building and testing Android apps", "via": "Installed with Android Studio or its SDK manager", "how": "Android Studio", "version": _property(part, real), "lock": "Android Studio looks after it: open its SDK Manager to update or remove it", "url": "https://developer.android.com/tools"}
    elif kind == "shims":
        by = next((n for n in ("pyenv", "rbenv", "nodenv", "mise", "asdf", "goenv", "jenv", "nvm", "fvm", "fnm", "volta", "plenv", "phpenv") if n in key), "a version manager")
        row |= {"name": f"Commands from {by}", "desc": f"{len(names)} commands that {by} passes on to the version you chose", "via": f"Made by {by}", "how": by, "lock": f"Change them with {by}"}
    elif kind == "python":
        row |= {"name": f"Python {key} commands", "desc": f"{len(names)} commands of packages in Homebrew’s Python {key}", "via": f"Installed with Homebrew’s Python {key}", "how": "Homebrew’s Python", "lock": "They belong to packages in Homebrew’s Python, which the panel only shows"}
    elif kind == "known":
        tool = KNOWN[key]
        main = next(((e, r) for e, r in found if e.name == key), found[0])
        first, real = main
        itself = key in names or os.path.basename(real) == key and key not in ("bun", "deno", "rustup")          # those do something else under another name
        mine = [str(P.expand(h)) for h in tool.home if os.path.lexists(P.expand(h))]
        row |= {"name": key if key in names else first.name, "path": str(first), "title": tool.title if tool.title != key else None, "desc": tool.about, "url": tool.url or None, "ref": key, "root": mine or None, "real": real, "version": _number(real), "updatable": bool(tool.update) and itself, "blind": bool(tool.update) and itself and not tool.newest,          # another command of the tool would take these words for something else
               
                "link": os.path.realpath(first) if first.is_symlink() else None, "via": "Installed with its own installer", "how": "Its own installer"}
    else:
        name = next((n for n in names if n in ABOUT), first.name)
        title, about, url = ABOUT.get(name, ("", "", ""))
        row |= {"name": name, "title": title if title and title != name else None, "real": real if name in _SAY and installed(real) else None, "desc": about, "url": url or None, "version": _number(real), "root": None,
                "how": "go install" if first.parent == P.expand("go/bin") else "Its own installer" if kind != "file" or title else "Its own installer, or you", "via": "Built with go install" if first.parent == P.expand("go/bin") else f"Link to {P.tilde(os.path.realpath(first))}" if first.is_symlink() else "Placed here by its own installer or by you"}
    row["added"] = system.born(first.lstat())
    if all(e.is_symlink() and not os.path.exists(e) for e, _ in found):
        row |= {"status": "broken", "problem": "The link points to something that no longer exists"}
    if not row["lock"] and row["name"] == "brew":
        row["lock"] = "Homebrew itself: the other Homebrew tools need it"
    away = next((os.path.dirname(p) for p in row["places"] if not inside(p, P.home)), None)
    if not row["lock"] and away:
        row["lock"] = f"It is in {away}, " + ("which it shares with Homebrew" if os.access(away, os.W_OK) else "where only an administrator can change things") + ", so the panel leaves it alone"
    return row


def _number(text: str) -> str | None:
    """A version in the folder names of a path."""
    for part in reversed(text.split("/")[:-1]):
        if match := re.fullmatch(r"v?(\d+(?:\.\d+)+[\w.+-]*)", part):
            return match[1]
    match = _NUMBER.search(text.rsplit("/", 1)[-1])
    return match[1].split("-macos")[0].split("-linux")[0] if match else None


def _app_version(app: Path) -> str | None:
    try:
        return plistlib.loads((app / "Contents/Info.plist").read_bytes()).get("CFBundleShortVersionString")
    except (OSError, ValueError, plistlib.InvalidFileException):
        return None


def _property(part: Path, real: str) -> str | None:
    for folder in (Path(real).parent, Path(real).parent.parent, part):
        if match := re.search(r"(?m)^Pkg\.Revision=(\S+)", read_text(folder / "source.properties", 5000) or ""):
            return match[1]
    return None


# ------------------------------------------------------------------ asking a tool itself
def _file() -> Path:
    return P.state / "command-versions.json"


def _versions(rows: list[dict[str, Any]]) -> None:
    """Ask the tools on the list for their version, once for every new copy of the program."""
    try:
        kept = json.loads(_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        kept = {}

    def one(row: dict[str, Any]) -> tuple[str, str | None] | None:
        real = row.pop("real")
        try:
            info = os.stat(real)
        except OSError:
            return None
        key = f"{real} {info.st_mtime_ns} {info.st_size}"
        found = kept.get(key) or version(row["path"])
        row["version"] = found or row["version"]
        return key, found
    with ThreadPoolExecutor(6) as pool:
        now = dict(x for x in pool.map(one, rows) if x and x[1])
    if now != kept:
        private_dir(P.state)
        write_private(_file(), json.dumps(now))


def ask(program: str, *words: str, timeout: int = 20) -> str | None:
    """What a tool answers. It starts in an empty folder, so it can't take a project for its own."""
    from .scan_tools import env
    with TemporaryDirectory() as empty:
        try:
            done = subprocess.run([program, *words], capture_output=True, text=True, errors="replace", timeout=timeout, env=env(), stdin=subprocess.DEVNULL, cwd=empty)
        except (OSError, subprocess.SubprocessError):
            return None
    return (done.stdout + done.stderr) if done.returncode == 0 else None


def version(program: str) -> str | None:
    match = _NUMBER.search(ask(program, "--version") or "")
    return match[1] if match else None


def newest(tool: dict[str, Any]) -> str | None:
    """The newest version of a tool on the list. None when there is no place to look it up."""
    from . import updates
    how = KNOWN[tool["ref"]].newest
    if not how:
        return None
    if how[0] == "ask":
        said = ask(tool["path"], *how[1:], timeout=40)
        if said is None:
            raise RuntimeError(f"{tool['ref']} did not answer")
        match = re.search(r'"latest_?[vV]ersion"\s*:\s*"([^"]+)"', said) or re.search(r'"available"\s*:\s*\{[^{}]*"version"\s*:\s*"([^"]+)"', said)
        return match[1] if match else None
    if how[0] == "github":
        return str(updates.fetch_json(f"https://api.github.com/repos/{how[1]}/releases/latest")["tag_name"]).lstrip("v")
    return updates.latest_version("npm" if how[0] == "npm" else "uv", how[1])


def update_command(tool: dict[str, Any]) -> list[str]:
    return [tool["path"], *KNOWN[tool["ref"]].update]


def back_command(tool: dict[str, Any]) -> list[str] | None:
    known = KNOWN[tool["ref"]]
    return [tool["path"], *known.exact, tool["version"]] if known.exact and tool.get("version") else None


# ------------------------------------------------------------------ taking one away
def files(tool: dict[str, Any]) -> list[str]:
    """Everything that goes: the commands, and the program's own folders. Checked again right before anything moves."""
    out = [p for p in tool.get("places") or [] if os.path.lexists(p)]
    out += [r for r in tool.get("root") or [] if os.path.lexists(r) and not any(inside(r, o) for o in out)]
    return [p for p in dict.fromkeys(out) if not any(p != o and inside(p, o) for o in out)]


def movable(path: str | Path) -> bool:
    """A command or program folder in the home folder, never a folder that holds more than one tool."""
    path = Path(path)
    if not inside(path, P.home) or path == P.home or not inside(os.path.realpath(path.parent), os.path.realpath(P.home)):          # a folder on the way can be a link to a place that others use too
        return False
    relative = str(path)[len(str(P.home)) + 1:]
    program = {h for k in KNOWN.values() for h in k.home}
    if path.is_dir() and not path.is_symlink():
        return relative in program or (bool(_VERSIONS.match(path.name)) and relative.count("/") >= 1)
    return path.parent in folders([]) or path.parent.name in ("bin", "shims") or relative in program


def background(tool: dict[str, Any]) -> str | None:
    """What still starts this tool by itself, such as a background service. Moving the program away would leave that broken."""
    mine, names = files(tool), set(tool.get("bins") or [])
    places = [P.expand("Library/LaunchAgents"), Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")] if not system.LINUX else [P.expand(".config/systemd/user"), P.expand(".local/share/systemd/user"), P.expand(".config/autostart"), Path("/etc/systemd/user"), Path("/etc/systemd/system")]
    for folder in places:
        for file in sorted([*folder.iterdir(), *folder.glob("*.d/*.conf")]) if folder.is_dir() else ():          # Ubuntu can keep the changes to a service in a folder next to it
            if file.is_file():
                try:
                    text = file.read_bytes().decode("utf-8", errors="ignore")
                    data = plistlib.loads(file.read_bytes()) if file.suffix == ".plist" else {}
                except (OSError, ValueError, plistlib.InvalidFileException):
                    continue
                data = data if isinstance(data, dict) else {}
                started = [" ".join(str(w) for w in (data.get("Program"), *(data.get("ProgramArguments") or [])) if w)] if data else re.findall(r"(?m)^\s*Exec\w*\s*=[-@:+!|]*\s*(.+)$", text)
                text = re.sub(r"%h\b|\$\{HOME\}|\$HOME\b|(?<![\w/])~(?=/)", str(P.home), " ".join([text, json.dumps(data, default=str), *started]) + " ")          # the ways these files write the home folder
                words = {w for line in started for w in _started(line)}
                if any(re.search(rf"{re.escape(m)}(?=[/\"'<\s;|&)]|$)", text) for m in mine) or words & names:          # also by its name alone
                    return file.parent.stem if file.suffix == ".conf" else file.stem
    return None


def _started(line: str) -> set[str]:
    """The names of the programs one line of a service starts. In `/usr/bin/other run` the second word is only told to the first; behind `env` or in what a shell is told it can be a program."""
    words = [w for w in re.split(r"[\s\"';|&()]+", line) if w]
    through = bool(words) and os.path.basename(words[0]) in ("env", "sh", "bash", "zsh", "dash", "fish", "nice", "ionice", "nohup", "sudo", "exec", "caffeinate", "flock", "timeout", "time", "stdbuf", "setsid", "chrt", "taskset", "setpriv", "runuser", "su", "systemd-run", "systemd-inhibit", "systemd-cat", "dbus-run-session", "xvfb-run", "unshare", "firejail", "bwrap", "chronic")
    return {part for w in (words if through else words[:1]) for part in (w, w.rpartition("=")[2])}


def running(tool: dict[str, Any]) -> bool:
    """Whether a program from its own folders, or the command itself, is running right now. When nobody can tell, it counts as running."""
    from .scan_tools import output
    said = output(["/bin/ps", "-axo", "comm="] if not system.LINUX else ["ps", "-eo", "args="], 15)
    if not said:
        return True
    mine = files(tool) + [os.path.realpath(p) for p in tool.get("places") or []]
    return any(line == m or line.startswith((m + "/", m + " ")) for line in said.splitlines() for m in mine)
