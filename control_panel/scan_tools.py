"""Read-only scan of developer tools: Homebrew, npm, pnpm, Bun, uv, pipx, Cargo, .NET, Python installs and stand-alone commands."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
import tomllib
from typing import Any, Callable

from . import guard, system
from .apps import which
from .paths import P, read_text
from .redact import MASK, VAULT, in_urls
from .scan_ai import clean, digest, iso
from .system import born

BREW_ENV = {"HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ANALYTICS": "1", "HOMEBREW_NO_ENV_HINTS": "1", "HOMEBREW_NO_AUTOREMOVE": "1",
            "HOMEBREW_NO_INSTALL_CLEANUP": "1", "HOMEBREW_NO_COLOR": "1"}
LABEL = {"brew": "Homebrew", "cask": "Homebrew (cask)", "npm": "npm", "pnpm": "pnpm", "bun": "Bun", "uv": "uv", "pipx": "pipx",
         "cargo": "Cargo", "dotnet": ".NET tool", "python": "Python", "cli": "Stand-alone command", "apt": "apt", "snap": "Snap", "flatpak": "Flatpak", "appimage": "AppImage", "own": "Its own installer"}


def env() -> dict[str, str]:
    """A login-like environment: the usual tool folders on PATH, and no analytics or auto-updates from Homebrew."""
    path = [*system.BIN, str(P.expand(".local/bin")), str(P.expand(".cargo/bin")), str(P.expand(".bun/bin"))]
    current = os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin").split(":")
    return {**os.environ, **BREW_ENV, "HOME": str(P.home), "PATH": ":".join([*[p for p in path if p not in current], *current]), "NO_COLOR": "1"}


def output(argv: list[str], timeout: int = 60, cwd: str | None = None) -> str | None:
    """Standard output, or None if the tool is missing or failed."""
    program = which(argv[0])
    if not program:
        return None
    try:
        done = subprocess.run([program, *argv[1:]], capture_output=True, text=True, timeout=timeout, env=env(), stdin=subprocess.DEVNULL, cwd=cwd)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def npm_version() -> str | None:
    """The version of the npm that commands use right now."""
    return (output(["npm", "--version"], 20) or "").strip() or None


def _item(kind: str, name: str, path: str | Path, *, inventory: str, desc: str = "", version: str | None = None, manager: str | None = None,
          lock: str | None = None, bins: list[str] | None = None, **more: Any) -> dict[str, Any]:
    policy = guard.policy(inventory, name, inventory.partition(":")[0], P.tilde(path))
    places = [str(p) for p in (path, *(more.get("places") or ()), *(more.get("root") or ()))]
    held = guard.lock_reason(name, *(P.tilde(p) for p in places), *(P.tilde(os.path.realpath(p)) for p in places), policy_name=policy)
    return {
        "id": digest(kind, name, path), "kind": kind, "name": name, "path": str(path), "desc": clean(desc), "scope": "user", "project": None,
        "apps": [], "bundle": None, "status": "ok", "enabled": True, "version": version, "manager": manager or kind, "policy": policy,
        "lock": held or lock, "inventory": inventory, "bins": sorted(set(bins or [])), "via": f"Installed with {LABEL[manager or kind]}", **more,
    }


def cask_wants_password(cask: dict[str, Any]) -> bool:
    """Whether Homebrew runs an installer for it that asks for the password of this Mac. Nobody can type that here."""
    return any(isinstance(a, dict) and (a.get("pkg") or a.get("installer")) for a in cask.get("artifacts") or [])


def homebrew() -> list[dict[str, Any]]:
    if not which("brew"):
        return []
    text = output(["brew", "info", "--json=v2", "--installed"], 120)
    if text is None:
        raise RuntimeError("brew info failed")
    data, out = json.loads(text), []
    prefix = Path(system.BREW if Path(f"{system.BREW}/bin/brew").exists() else "/usr/local")
    bins: dict[str, list[str]] = {}
    for folder in ("bin", "sbin"):
        for entry in (prefix / folder).iterdir() if (prefix / folder).is_dir() else ():
            if entry.is_symlink():
                match = re.search(r"Cellar/([^/]+)/", os.readlink(entry))
                if match:
                    bins.setdefault(match.group(1), []).append(entry.name)
    needed: dict[str, set[str]] = {}
    for formula in data["formulae"]:
        for dep in (formula["installed"] or [{}])[-1].get("runtime_dependencies") or []:
            needed.setdefault(dep["full_name"].split("/")[-1], set()).add(formula["name"])
    for cask in data["casks"]:
        for dep in (cask.get("depends_on") or {}).get("formula") or []:
            needed.setdefault(dep.split("/")[-1], set()).add(cask["token"])
    for formula in data["formulae"]:
        info, name = (formula["installed"] or [{}])[-1], formula["name"]
        on_request = bool(info.get("installed_on_request"))
        out.append(_item("brew", name, prefix / "Cellar" / name, inventory=f"brew-formula:{name}", desc=formula.get("desc") or "",
                         version=info.get("version"), url=formula.get("homepage"), added=iso(info.get("time")), bins=bins.get(name), source=formula.get("tap"),
                         needed_by=sorted(needed.get(name, ())), on_request=on_request, ref=formula["full_name"], outdated=bool(formula.get("outdated")), latest=_stable(formula),
                         held="Pinned in Homebrew, so it stays at this version" if formula.get("pinned") else None,
                         via="Installed with Homebrew" if on_request else "Installed by Homebrew because another package needs it"))
    for cask in data["casks"]:
        token = cask["token"]
        names = [os.path.basename(str(b)) for a in cask.get("artifacts") or [] for b in (a.get("binary") or [])[:1] if isinstance(a, dict)]
        if any(a.get("app") for a in cask.get("artifacts") or [] if isinstance(a, dict)):
            continue                                       # a Mac app: macapps.py lists it with the others
        out.append(_item("brew", token, prefix / "Caskroom" / token, inventory=f"brew-cask:{token}", manager="cask", desc=cask.get("desc") or "",
                         version=cask.get("installed"), url=cask.get("homepage"), added=iso(cask.get("installed_time")), bins=names, source=cask.get("tap"),
                         needed_by=[], on_request=True, ref=cask["full_token"], outdated=bool(cask.get("outdated")), latest=cask.get("version")))
        if cask_wants_password(cask) and not guard.has_rule(f"brew-cask:{token}"):
            out[-1]["policy"] = guard.strictest(out[-1]["policy"], "NEEDS_USER_SUDO")
    listed = {t["name"] for t in out if t["manager"] == "brew"}
    for folder in sorted((prefix / "Cellar").iterdir()) if (prefix / "Cellar").is_dir() else ():
        versions = sorted(v.name for v in folder.iterdir() if v.is_dir() and not v.name.startswith(".")) if folder.is_dir() else []
        if versions and folder.name not in listed:        # Homebrew leaves these out, for example when it does not trust their tap
            out.append(_item("brew", folder.name, folder, inventory=f"brew-formula:{folder.name}", version=versions[-1], bins=bins.get(folder.name), needed_by=[], on_request=True,
                             desc="Installed, but Homebrew no longer lists it, usually because it does not trust the tap it came from",
                             lock=f"Homebrew does not list it. To remove it, run in Terminal: brew uninstall --force {folder.name}"))
    return out


def runs_on(program: str | Path) -> str | None:
    """The Homebrew package this program belongs to, such as the Python a tool was made with."""
    match = re.search(r"/Cellar/([^/]+)/", os.path.realpath(program)) if program else None
    return match[1] if match else None


def _address(address: str) -> str:
    """The panel remembers a key in it, so that it is blanked wherever it turns up."""
    for start, stop, what in sorted(in_urls(address, long=12), reverse=True):          # uv needs it to install the tool again, but it is never shown
        VAULT.learn(what, address[start:stop], always=True)
        if stop - start < 6:                                 # too short to be found again wherever it turns up
            address = address[:start] + MASK + address[stop:]
    return address


def from_before(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The list an earlier version saved, which did not look for keys in these."""
    return [{**t, "with": [_address(str(w)) for w in t["with"]]} if t.get("with") else t for t in tools]


def _wanted(request: dict[str, Any]) -> str | None:
    """One line of what a tool was installed with, the way uv takes it."""
    name = request.get("name", "") + (f"[{','.join(request['extras'])}]" if request.get("extras") else "")
    if request.get("git") or request.get("url"):
        address = _address(str(request.get("git") or request["url"]))
        return f"{name} @ " + (f"git+{address}" if request.get("git") else address)
    return next((str(request[k]) for k in ("directory", "path", "editable") if isinstance(request.get(k), str)), None) or (name + (request.get("specifier") or "") if name else None)


def _stable(formula: dict[str, Any]) -> str | None:
    stable, revision = (formula.get("versions") or {}).get("stable"), formula.get("revision")
    return f"{stable}_{revision}" if stable and revision else stable


def _npm_folders() -> dict[str, Path]:
    if not which("npm"):
        return {}
    root = Path((_must(["npm", "root", "-g"])).strip())
    return {str(p.relative_to(root)): p for p in [*(p for p in root.glob("*") if not p.name.startswith(("@", "."))), *root.glob("@*/*")]}


def _pnpm_folders() -> dict[str, Path]:
    """pnpm keeps every global package in a folder of its own, so only pnpm knows where they are."""
    if not which("pnpm"):
        return {}
    found = json.loads(_must(["pnpm", "ls", "-g", "--json", "--depth", "0"]) or "[]")
    return {name: Path(info["path"]) for place in found for name, info in (place.get("dependencies") or {}).items() if info.get("path")}


def _bun_folders() -> dict[str, Path]:
    root = P.expand(".bun/install/global/node_modules")
    try:
        return {name: root / name for name in json.loads((root.parent / "package.json").read_text()).get("dependencies", {})}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, AttributeError) as error:   # it is being written, or damaged: not the same as nothing being there
        raise RuntimeError("Bun’s list of packages can’t be read") from error


def _must(argv: list[str]) -> str:
    """Output of a listing that has to work: treating a failure as "nothing installed" would look like everything was removed."""
    text = output(argv, 40)
    if text is None:
        raise RuntimeError(f"{argv[0]} could not list its packages")
    return text


NPM_ITSELF = "npm removes itself if this goes; " + ("it belongs to Node" if system.LINUX else "Homebrew’s Node owns it")


def _shared(manager: str, name: str, folder: Path) -> str | None:
    """On Ubuntu npm often installs into a folder that belongs to the whole computer, where only an administrator can change things."""
    if not system.LINUX or os.access(folder.parent, os.W_OK):
        return None
    return f"It was installed for every account on this computer, so this needs your password. In Terminal: sudo {manager} {'install' if name == 'npm' else 'uninstall'} -g {name}"


def needs_admin(manager: str) -> bool:
    """Whether this installer puts things in a folder only an administrator can change."""
    root = (output([manager, "root", "-g"], 30) or "").strip()
    place = next((p for p in (Path(root), *Path(root).parents) if p.exists()), None) if root.startswith("/") else None
    return bool(place) and not os.access(place, os.W_OK)


def _came_from(manager: str, folders: dict[str, Path]) -> dict[str, str]:
    """What the installer wrote down about where each global package came from: an address, a folder or a version."""
    root = next((Path(str(f)[: -len(n) - 1]) for n, f in folders.items() if str(f).endswith("/" + n)), None)
    try:
        if manager == "npm":
            kept = json.loads((root / ".package-lock.json").read_text()).get("packages", {}) if root else {}
            return {n: "link:" if (kept.get(f"node_modules/{n}") or {}).get("link") else str((kept.get(f"node_modules/{n}") or {}).get("resolved") or "") for n in folders}
        if manager == "bun":
            return {n: str(v) for n, v in json.loads((P.expand(".bun/install/global/package.json")).read_text()).get("dependencies", {}).items()}
    except (OSError, ValueError, AttributeError):
        return {}
    listed = json.loads(output(["pnpm", "ls", "-g", "--json", "--depth", "0"], 40) or "[]") if folders else []
    return {n: next((str(info[k]) for k in ("resolved", "version") if re.match(r"(link|file|git|https?|github|workspace)", str(info.get(k) or ""))), "") for place in listed for n, info in (place.get("dependencies") or {}).items()}


def _elsewhere(name: str, folder: Path, package: dict[str, Any], source: str) -> bool:
    """Whether a package is not the one of that name on npmjs.com: a link to your own folder, a git address, a private registry, or something installed under another name."""
    if folder.is_symlink() and not re.search(r"/(\.pnpm|store|links|global)/", os.path.realpath(folder)) or package.get("name") not in (None, name):
        return True
    return bool(re.match(r"(?i)(link|file|git|github|gitlab|bitbucket|npm|workspace|ssh)[:+]|https?://(?!registry\.npmjs\.org/|registry\.yarnpkg\.com/)|[./~]", source)) or bool(re.fullmatch(r"[\w.-]+/[\w.-]+(#.*)?", source))


def not_public(p: dict[str, Any]) -> str | None:
    """Looked at right before an update: whether the package that is there now is still the public one with this name."""
    own = "It comes from a folder or address of your own now, and an update would put the public package with the same name in its place. Press Rescan"
    try:
        if p["manager"] in ("npm", "pnpm", "bun"):
            folder = Path(p["path"])
            package = json.loads((folder / "package.json").read_text(encoding="utf-8"))
            sources = _came_from(p["manager"], {p["name"]: folder})
            return own if _elsewhere(p["name"], folder, package, sources.get(p["name"], "")) else None
        listing = {"uv": python_tools, "pipx": python_tools, "cargo": other_tools}[p["manager"]]
        now = next((t for t in listing() if t["manager"] == p["manager"] and t["name"] == p["name"]), None)
    except FileNotFoundError:
        return None                                          # nothing is there, so nothing can be replaced
    except (OSError, ValueError, KeyError, RuntimeError):
        return "It is not there the way it was when the list was made. Press Rescan"
    return own if now and now.get("from_git") and not p.get("from_git") else None


def node_packages() -> list[dict[str, Any]]:
    out, node = [], runs_on(which("node") or "")
    for manager, listing in (("npm", _npm_folders), ("pnpm", _pnpm_folders), ("bun", _bun_folders)):
        folders = listing()
        sources = _came_from(manager, folders)
        for name, folder in folders.items():
            try:
                package = json.loads((folder / "package.json").read_text(encoding="utf-8"))
            except FileNotFoundError:
                if not folder.is_dir():
                    continue
                package = {}                                 # the list names it and its folder is there, so it was not put here whole
            except (OSError, ValueError) as error:           # it is being written, or damaged: not the same as gone, so the list from before stays
                raise RuntimeError(f"what {manager} says about {name} can’t be read") from error
            binaries = package.get("bin")
            binaries = list(binaries) if isinstance(binaries, dict) else [name.split("/")[-1]] if binaries else []
            homepage = str(package.get("homepage") or "")
            itself = manager == "npm" and name == "npm"
            out.append(_item("node", name, folder, manager=manager, inventory=f"{manager}-global:{name}", desc=str(package.get("description") or ""),
                             version=package.get("version"), bins=binaries, url=homepage if homepage.startswith("https://") else f"https://www.npmjs.com/package/{name}",
                             added=iso(born(folder.stat())), ref=name, runs_on=node if manager != "bun" else None, from_git=_elsewhere(name, folder, package, sources.get(name, "")),
                             lock=NPM_ITSELF if itself else _shared(manager, name, folder), updatable=itself and not _shared(manager, name, folder)))
    return out


def dist_info(folder: Path) -> dict[str, str]:
    text = ""
    try:
        text = (folder / "METADATA").read_text(encoding="utf-8", errors="replace")[:20000]
    except OSError:
        pass
    out: dict[str, str] = {}
    for line in text.split("\n\n", 1)[0].splitlines():
        key, sep, value = line.partition(": ")
        if sep:
            out.setdefault(key.lower(), value.strip())
    return out


def _packages(site: Path) -> dict[str, dict[str, str]]:
    return {re.sub(r"[-_.]+", "-", folder.name.split("-")[0]).lower(): dist_info(folder) for folder in site.glob("*.dist-info")}


def python_tools() -> list[dict[str, Any]]:
    out = []
    for receipt in sorted(P.expand(".local/share/uv/tools").glob("*/uv-receipt.toml")):
        folder = receipt.parent
        try:
            tool, known = tomllib.loads(receipt.read_text(encoding="utf-8")).get("tool", {}), True
        except (OSError, tomllib.TOMLDecodeError):
            tool, known = {}, False                          # nobody can tell where it came from, so the public package with that name does not take its place
        request = next((r for r in tool.get("requirements", []) if re.sub(r"[-_.]+", "-", str(r.get("name"))).lower() == re.sub(r"[-_.]+", "-", folder.name).lower()), {})          # half a receipt says nothing about where it came from
        meta = next((_packages(s).get(folder.name, {}) for s in folder.glob("lib/python*/site-packages")), {})
        out.append(_item("python", folder.name, folder, manager="uv", inventory=f"uv-tool:{folder.name}", desc=meta.get("summary", ""), version=meta.get("version"),
                         bins=[e.get("name", "") for e in tool.get("entrypoints", [])], added=iso(born(folder.stat())), url=request.get("git"),
                         ref=folder.name + (f"[{','.join(request['extras'])}]" if request.get("extras") else ""), from_git=not known or not request or any(request.get(k) for k in ("git", "url", "path", "directory", "editable")) or any((tool.get("options") or {}).get(k) for k in ("index", "index-url", "extra-index-url", "find-links", "no-index")),
                         rule=request.get("specifier"), runs_on=runs_on(folder / "bin/python"), **{"with": [w for r in tool.get("requirements", []) if r is not request and (w := _wanted(r))]}))
    text = _must(["pipx", "list", "--json"]) if which("pipx") else "{}"
    for name, venv in json.loads(text).get("venvs", {}).items():
        main = venv.get("metadata", {}).get("main_package", {})
        folder = next((p for p in (P.expand(".local/pipx/venvs") / name, P.expand(".local/share/pipx/venvs") / name) if p.exists()), P.expand(".local/pipx/venvs") / name)
        meta = next((_packages(s).get(re.sub(r"[-_.]+", "-", name).lower(), {}) for s in folder.glob("lib/python*/site-packages")), {})
        spec = str(main.get("package_or_url") or name)
        out.append(_item("python", name, folder, manager="pipx", inventory=f"pipx:{name}", desc=meta.get("summary", ""), version=main.get("package_version"),
                         bins=main.get("apps") or [], added=iso(born(folder.stat())) if folder.exists() else None, ref=name,
                         from_git=not re.fullmatch(r"[A-Za-z0-9][\w.-]*(\[[\w,. -]*\])?\s*([=<>!~][\w.*,<>=!~ +-]*)?", spec) or any("index" in str(a) or "find-links" in str(a) for a in main.get("pip_args") or ()), runs_on=runs_on(folder / "bin/python"), injected=sorted(venv.get("metadata", {}).get("injected_packages") or ())))
    for site in sorted(Path(f"{system.BREW}/lib").glob("python3.*/site-packages")):
        version = site.parent.name.removeprefix("python")
        packages = {name: meta.get("version", "") for name, meta in _packages(site).items()}
        if packages:
            out.append(_item("python", f"Python {version} packages", site, manager="python", inventory=f"python-env:{version}", version=version, packages=packages,
                             desc=f"{len(packages)} packages in Homebrew’s Python {version}", lock="Homebrew manages these packages; view only",
                             via="Installed with Homebrew’s Python"))
    return out


def _dotnet_commands(folder: Path) -> list[str]:
    """What a .NET tool is called in a Terminal, which is often not the name of its package."""
    found = []
    for file in sorted(folder.glob("*/*/tools/*/*/DotnetToolSettings.xml"))[:1]:
        found = re.findall(r"<Command\s[^>]*\bName=[\"']([\w.-]+)[\"']", read_text(file, 20_000) or "")
    return found


def other_tools() -> list[dict[str, Any]]:
    out = []
    try:
        crates = json.loads(P.expand(".cargo/.crates2.json").read_text()).get("installs", {})
    except FileNotFoundError:
        crates = {}
    except (OSError, ValueError, AttributeError) as error:
        raise RuntimeError("Cargo’s list of programs can’t be read") from error
    for spec, info in crates.items():
        name, version, *_ = spec.split(" ")
        out.append(_item("tool", name, P.expand(".cargo/bin"), manager="cargo", inventory=f"cargo-crate:{name}", version=version, bins=info.get("bins"), ref=name,
                         url=f"https://crates.io/crates/{name}", from_git=not re.search(r"\((?:registry\+https://github\.com/rust-lang/crates\.io-index|sparse\+https://index\.crates\.io)/?\)$", spec)))
    for folder in sorted(P.expand(".dotnet/tools/.store").glob("*")):
        versions = [v.name for v in folder.iterdir() if v.is_dir() and v.name[0].isdigit()] if folder.is_dir() else []
        if versions:
            from .updates import version_key
            newest = max(versions, key=lambda v: version_key(v, "dotnet"))
            out.append(_item("tool", folder.name, folder, manager="dotnet", inventory=f"dotnet-tool:{folder.name}", version=newest, ref=folder.name,
                             bins=_dotnet_commands(folder / newest) or [folder.name], url=f"https://www.nuget.org/packages/{folder.name}"))
    return out


def standalone(owned: set[str], tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Commands no package manager above claims: makers' own installers, app helpers and your own scripts. `clitools` finds them."""
    from . import clitools, managers
    out = []
    for row in clitools.find(owned, managers.terminal_path() if P.real_home else [], [t for t in tools if t["kind"] == "macapp"], {str(t.get("ref")).split("/")[-1] for t in tools if t["kind"] == "brew" and t["manager"] == "cask"}):
        row.pop("real", None)
        first = row.pop("path")
        ruled = guard.first_rule([f"cli:{P.tilde(p)}" for p in row.get("places") or ()]) or f"cli:{P.tilde(first)}"          # one tool can have several commands, and the strictest rule for any of them counts
        out.append(_item("tool", row.pop("name"), first, manager="cli", inventory=ruled, born=row["added"], **{**row, "added": iso(row["added"])}))
    return out


def present(manager: str, name: str) -> bool | None:
    """Whether a package is here at this very moment, so that an Undo of installing it never uninstalls one that was here before. None when that can't be found out."""
    bare = re.sub(r"\[.*\]$", "", name.rsplit("/", 1)[-1] if manager in ("brew", "cask") else name)
    plain = re.sub(r"[-_.]+", "-", bare).lower()
    try:
        if manager in ("brew", "cask"):
            return any(any(v.is_dir() and not v.name.startswith(".") for v in folder.iterdir()) for prefix in ((system.BREW, "/usr/local") if P.real_home else ()) if (folder := Path(prefix) / ("Cellar" if manager == "brew" else "Caskroom") / bare).is_dir())          # an empty folder is what an uninstall can leave behind
        if manager in ("npm", "pnpm", "bun"):
            return bare in {"npm": _npm_folders, "pnpm": _pnpm_folders, "bun": _bun_folders}[manager]()
        if manager == "uv":
            return P.expand(f".local/share/uv/tools/{plain}").is_dir()
        if manager == "pipx":
            return any(P.expand(f"{base}/{part}").is_dir() for base in (".local/pipx/venvs", ".local/share/pipx/venvs") for part in (bare, plain))
        if manager == "cargo":
            return any(spec.split(" ")[0] == bare for spec in json.loads(P.expand(".cargo/.crates2.json").read_text()).get("installs", {}))
        if manager == "dotnet":
            return P.expand(f".dotnet/tools/.store/{bare.lower()}").is_dir()
        if manager == "snap":
            return Path("/snap", bare).is_dir()
        if manager == "flatpak":
            return output(["flatpak", "info", bare], 20) is not None
        if manager == "apt":
            from . import linuxapps
            return linuxapps.has_package(bare)
    except FileNotFoundError:
        return False
    except (OSError, ValueError, KeyError, RuntimeError):
        return None
    return False


def version_now(p: dict[str, Any]) -> str | None:
    """The version of one tool at this very moment, or None when that can't be found out."""
    try:
        if p["manager"] == "cli":
            from . import clitools
            return clitools.version(p["path"])
        return next((t["version"] for t in GROUPS[p["kind"]]() if (t["manager"], t.get("ref") or t["name"]) == (p["manager"], p.get("ref") or p["name"])), None)
    except Exception:  # noqa: BLE001 - whatever goes wrong, nobody knows then
        return None


def dead(command: str, tool: dict[str, Any] | None = None) -> str | None:
    """Why a command can’t start, from the first line of its file alone: the program it was made for is gone.
    With `tool`: only when the command is that installation's own. Another program with the same name can come first."""
    path = which(command)
    if path and tool:
        from .safe_updates import own_command
        path = own_command({**tool, "bins": [command]})
    if not path:
        return None
    try:
        with open(path, "rb") as handle:
            line = handle.readline(300)
    except OSError:
        return None
    if not line.startswith(b"#!"):
        return None
    words = line[2:].decode(errors="replace").split()
    if not words or os.path.basename(words[0]) == "env" or os.path.exists(words[0]):
        return None
    return f"It was made for {P.tilde(words[0])}, which is not on this {system.COMPUTER} any more"


def connectors() -> list[dict[str, str]] | None:
    """Connectors your Claude account has right now, as Claude Code lists them. None if it could not be asked.

    Asked from an empty folder, so Claude Code does not start the servers on this Mac just to check them.
    """
    if not P.real_home or not which("claude"):
        return None
    with TemporaryDirectory() as empty:
        text = output(["claude", "mcp", "list"], 60, cwd=empty)
    return None if text is None else parse_connectors(text)


def parse_connectors(text: str) -> list[dict[str, str]]:
    found = re.findall(r"(?m)^claude\.ai (.+?): (https?://\S+) - (.+)$", text)
    return [{"name": name, "url": url, "state": "ok" if "Connected" in state else "sign-in" if "auth" in state.lower() else "failed"} for name, url, state in found]


GROUPS: dict[str, Callable[[], list[dict[str, Any]]]] = {"brew": homebrew, "node": node_packages, "python": python_tools, "tool": other_tools, "macapp": lambda: _apps()}
if system.LINUX:
    GROUPS["apt"] = lambda: _apt()


def _apps() -> list[dict[str, Any]]:
    if system.LINUX:
        from . import linuxapps
        return linuxapps.tools()
    from . import macapps
    return macapps.tools()


def _apt() -> list[dict[str, Any]]:
    from . import linuxapps
    return linuxapps.packages()


def scan(only: set[str] | None = None, previous: list[dict[str, Any]] | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """All developer tools. A group whose listing fails keeps its previous entries, so nothing looks uninstalled by mistake."""
    out, warnings, previous = [], [], previous or []
    wanted = [g for g in GROUPS if only is None or g in only]
    with ThreadPoolExecutor(5) as pool:
        futures = {group: pool.submit(GROUPS[group]) for group in wanted}
    for group in GROUPS:
        old = [t for t in previous if t["kind"] == group and t["manager"] != "cli"]
        if group not in futures:
            out += old
            continue
        try:
            out += futures[group].result()
            if group == "macapp" and system.LINUX:
                from . import linuxapps
                for name in linuxapps.failed:
                    out += [t for t in old if t["manager"] == name]
                    warnings.append(f"Could not list the apps from {LABEL[name]}")
        except Exception as error:  # noqa: BLE001 - one broken tool must not hide the others
            out += old
            warnings.append(f"Could not list {LABEL.get(group, group)}: {type(error).__name__}")
    for tool in out:
        if tool["status"] == "ok" and tool["manager"] in ("npm", "pnpm", "bun", "uv", "pipx", "cargo", "dotnet") and (gone := next((r for b in tool["bins"][:4] if (r := dead(b, tool))), None)):
            tool.update(status="broken", problem=gone)
    owned = {str(P.expand(".local/bin") / b) for t in out if t["manager"] in ("uv", "pipx") for b in t["bins"]}
    owned |= {str(P.expand(".cargo/bin") / b) for t in out if t["manager"] == "cargo" for b in t["bins"]}
    owned |= {str(P.expand(".bun/bin") / b) for t in out if t["manager"] == "bun" for b in t["bins"]}
    return out + standalone(owned, out), warnings
