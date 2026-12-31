"""Which packages a project uses, read from its own files. Only reads, and runs nothing.

A part is one folder of a project with its own list of packages. A big project can have several.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import tomllib
from typing import Any, Callable, Iterable

from . import scan_tools
from .configio import ConfigError, loads_json
from .paths import is_dataless, read_text

BIG = 60_000_000
Package = tuple[str, str, bool]                          # name, version, only used while developing

# file: (kind, the public list its packages come from, what people call it)
LOCKS: dict[str, tuple[str, str, str]] = {
    "package-lock.json": ("npm", "npm", "npm"), "npm-shrinkwrap.json": ("npm", "npm", "npm"), "pnpm-lock.yaml": ("pnpm", "npm", "pnpm"), "yarn.lock": ("yarn", "npm", "Yarn"), "bun.lock": ("bun", "npm", "Bun"),
    "uv.lock": ("uv", "PyPI", "Python, with uv"), "poetry.lock": ("poetry", "PyPI", "Python, with Poetry"), "Pipfile.lock": ("pipenv", "PyPI", "Python, with Pipenv"),
    "Cargo.lock": ("cargo", "crates.io", "Rust"), "go.mod": ("go", "Go", "Go"), "Gemfile.lock": ("gem", "RubyGems", "Ruby"), "composer.lock": ("composer", "Packagist", "PHP"),
    "Package.resolved": ("swift", "SwiftURL", "Swift"), "pubspec.lock": ("dart", "Pub", "Dart and Flutter"), "packages.lock.json": ("nuget", "NuGet", ".NET"),
}
REQUIREMENTS = re.compile(r"^requirements([-_.][\w.-]+)?\.txt$")
MANIFESTS = {"package.json": "npm", "pyproject.toml": "PyPI", "Cargo.toml": "crates.io", "Gemfile": "RubyGems", "composer.json": "Packagist", "pubspec.yaml": "Pub", "Pipfile": "PyPI"}
_FAMILY = {"npm": ("npm", "pnpm", "yarn", "bun"), "PyPI": ("uv", "poetry", "pipenv"), "crates.io": ("cargo",), "RubyGems": ("gem",), "Packagist": ("composer",), "Pub": ("dart",)}


_ASKS = {"Cargo.toml": r"(?m)^\[(?:[\w.'()= \"-]+\.)?((?:dev-|build-)?dependencies)\b", "Gemfile": r"(?m)^\s*gem\s+[\"']([\w.-]+)", "pubspec.yaml": r"(?m)^(dependencies|dev_dependencies):\s*$"}          # whether these ask for packages at all


def interesting(name: str) -> bool:
    return name in LOCKS or name in MANIFESTS or bool(REQUIREMENTS.match(name))


def _npm_public(url: str | None) -> bool:
    return not url or url.startswith(("https://registry.npmjs.org/", "https://registry.yarnpkg.com/"))


# Lists of Python packages that anybody can read. A name from any other list could be private.
_PY_PUBLIC = re.compile(r"https://(?:[\w-]+\.)*(?:pypi\.org|pypi\.python\.org|pythonhosted\.org|pytorch\.org|pyg\.org|pypi\.nvidia\.com|anaconda\.org)(?:/|$)|https://storage\.googleapis\.com/jax-releases/")


def _up(root: Path, folder: str) -> list[Path]:
    """The folder of a lock file and the ones above it, up to the project itself. Settings in any of them can count."""
    steps = [s for s in folder.split("/") if s not in ("", ".")]
    return [root.joinpath(*steps[:n]) for n in range(len(steps), -1, -1)]


_MORE = re.compile(r"(?m)^\s*(?:-r|--requirement|-c|--constraint)[ \t=]*[\"']?([^\s\"'#]+)")


def _belonging(root: Path, folder: str, file: str) -> list[tuple[str, Path]]:
    """The other requirements files that bring this one in, straight or through another one: the lists they name count for it as well."""
    names: dict[Path, set[Path]] = {}
    for place in {p for up in _up(root, folder) for p in (up, up / "requirements")}:
        for f in sorted(place.glob("*.txt"))[:200] if place.is_dir() else ():
            if REQUIREMENTS.match(f.name):
                names[f] = {Path(os.path.normpath(f.parent / n)) for n in _MORE.findall(read_text(f, 5_000_000) or "")}
    mine = {Path(os.path.normpath(root / folder / file))}
    while more := {f for f, brings in names.items() if brings & mine} - mine:
        mine |= more
    return [(read_text(f, 5_000_000) or "", f.parent) for f in sorted(mine) if f in names and f.name != file or f in names and f.parent != root / folder]


def _py_lists(text: str, root: Path, folder: str, home: Path, file: str = "") -> list[str]:
    """Every list of Python packages that a requirements file, pip's settings or uv's settings name."""
    out, seen, waiting = [], set(), [(text, _up(root, folder)[0]), *(_belonging(root, folder, file) if file else ())]
    while waiting:
        text, place = waiting.pop()
        out += re.findall(r"(?m)^\s*(?:-[if][ \t]*|(?:--index-url|--extra-index-url|--find-links)[ \t=]+)[\"']?([^\s\"']+)", text)
        out += ["no list at all"] if re.search(r"(?m)^\s*--no-index\b", text) else []
        for name in _MORE.findall(text):          # other files that belong to this one can name a list too
            file = Path(os.path.normpath(place / name))
            if file in seen:
                continue
            seen.add(file)
            more = read_text(file, 5_000_000) if file.is_relative_to(root) and len(seen) < 50 else None
            if more is None:
                out.append("a file that can't be read")
            else:
                waiting.append((more, file.parent))
    said = scan_tools.env()
    for name in ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX", "UV_FIND_LINKS"):
        out += [word.rpartition("=")[2] if re.match(r"[\w-]+=\w+:", word) else word for word in (said.get(name) or "").split()]
    out += ["no list at all"] if any((said.get(name) or "0").strip().lower() not in ("0", "false", "no", "off", "") for name in ("PIP_NO_INDEX", "UV_NO_INDEX")) else []
    own = [Path(f) for f in [said.get("XDG_CONFIG_HOME"), *(said.get("XDG_CONFIG_DIRS") or "").split(":")] if f]          # both tools can be told to keep their settings somewhere else
    settings = [home / f for f in (".pip/pip.conf", ".config/pip/pip.conf", "Library/Application Support/pip/pip.conf")] + [Path("/etc/pip.conf"), Path("/Library/Application Support/pip/pip.conf"), Path("/etc/xdg/pip/pip.conf")]
    settings += [f / "pip/pip.conf" for f in own] + [place / name / "pip.conf" for place in _up(root, folder) for name in (".venv", "venv")] + [Path(file) for file in [said.get("PIP_CONFIG_FILE")] if file]
    for file in settings:
        words = read_text(file, 200_000) or ""
        out += ["settings that can't be read"] if not words and _unread(file) else []
        for value in re.findall(r"(?m)^\s*(?:(?:extra-)?index-url|find-links)\s*[=:]((?:[^\n]*)(?:\n[ \t]+\S[^\n]*)*)", words):
            out += value.split()
        out += ["no list at all"] if re.search(r"(?mi)^\s*no-index\s*[=:]\s*(1|true|yes|on)\b", words) else []
    for file in (home / ".config/uv/uv.toml", Path("/etc/uv/uv.toml"), *(f / "uv/uv.toml" for f in own), *[Path(f) for f in [said.get("UV_CONFIG_FILE")] if f], *(place / name for place in _up(root, folder) for name in ("uv.toml", "pyproject.toml"))):
        try:
            data = tomllib.loads(read_text(file, 2_000_000) or "")
        except ValueError:
            out.append("settings that can't be read")
            continue
        out += ["settings that can't be read"] if not data and _unread(file) else []
        data = (data.get("tool") or {}).get("uv") or {} if file.name == "pyproject.toml" else data
        for part in (data, data.get("pip") or {}):
            out += [str(i.get("url")) for i in part.get("index") or [] if isinstance(i, dict)] + [u for u in [part.get("index-url"), *(part.get("extra-index-url") or []), *(part.get("find-links") or [])] if isinstance(u, str)]
            out += ["no list at all"] if part.get("no-index") is True else []
    return out


def _unread(file: Path) -> bool:
    """Whether there is something in this file that could not be read."""
    try:
        return file.stat().st_size > 0 and read_text(file, 10) is None
    except FileNotFoundError:
        return False
    except OSError:
        return True


def brought_in(root: Path, folder: str, file: str) -> tuple[set[Path], bool]:
    """The other requirements files that installing this one installs from, whatever they are called, and whether all of them can be read."""
    first = Path(os.path.normpath(root / folder / file))
    seen, waiting, whole = {first}, [first], True
    while waiting:
        place = waiting.pop()
        text = read_text(place, 5_000_000) if place.is_relative_to(root) and len(seen) < 50 else None
        whole = whole and text is not None
        for name in _MORE.findall(text or ""):
            if (more := Path(os.path.normpath(place.parent / name))) not in seen:
                seen.add(more)
                waiting.append(more)
    return seen - {first}, whole


def python_private(root: Path, folder: str, file: str, home: Path) -> bool:
    """Whether what is in a requirements file could come from a list that is not public, by the settings around it."""
    text = read_text(root / folder / file, 5_000_000)
    return text is not None and not all(_PY_PUBLIC.match(url) for url in _py_lists(text, root, folder, home, file))


def named_lists(root: Path, folder: str, file: str) -> list[str]:
    """The lists of packages that a requirements file names itself, or that one of the files it brings in names."""
    texts = [read_text(f, 5_000_000) or "" for f in (Path(os.path.normpath(root / folder / file)), *sorted(brought_in(root, folder, file)[0]))]
    return sorted(m for text in texts for m in re.findall(r"(?m)^\s*(?:-[if]\b|--index-url|--extra-index-url|--find-links|--no-index)[^\n]*", text))


def _nuget_private(root: Path, folder: str, home: Path) -> bool:
    texts = [read_text(place / name, 500_000) for place in [*_up(root, folder), home / ".nuget/NuGet"] for name in ("nuget.config", "NuGet.config", "NuGet.Config")]
    return any(not re.match(r"https://(?:api|www)\.nuget\.org/", url) for text in texts for block in re.findall(r"(?s)<packageSources>(.*?)</packageSources>", text or "") for url in re.findall(r"""<add\s[^>]*value\s*=\s*["']([^"']+)""", block))


def _npm(text: str, sure: bool = False) -> list[Package]:
    """`sure` leaves out what has no address, because then the file does not say where it came from."""
    data, out = json.loads(text), []
    public = lambda url: _npm_public(url) and bool(url or not sure)  # noqa: E731
    for key, entry in (data.get("packages") or {}).items():
        if "node_modules/" in key and not entry.get("link") and entry.get("version") and public(entry.get("resolved")):
            out.append((entry.get("name") or key.rsplit("node_modules/", 1)[1], entry["version"], bool(entry.get("dev"))))

    def old(tree: dict[str, Any]) -> None:               # npm 6 and earlier
        for name, entry in tree.items():
            if re.match(r"\d", str(entry.get("version"))) and public(entry.get("resolved")):
                out.append((name, entry["version"], bool(entry.get("dev"))))
            old(entry.get("dependencies") or {})
    if "packages" not in data:
        old(data.get("dependencies") or {})
    return out


def _pnpm(text: str) -> list[Package]:
    """Each package says how it was got. One with an address of its own, that is not the public list's, could be private."""
    out, on = [], False
    for line in text.splitlines():
        if line[:1].strip():
            on, last = line.startswith("packages:"), None
        elif on and re.match(r"  \S", line):
            m = re.match(r"""  ['"]?/?((?:@[^@/\s'"]+/)?[^@/\s'"(]+)[@/](\d[^:'"(\s_]*)""", line)
            last = (m[1], m[2], False) if m else None
            out += [last] if last else []
        elif on and last and line.startswith("   ") and not re.match(r"\s*['\"]?deprecated", line) and (re.search(r"\b(?:type['\"]?\s*:\s*['\"]?(?:git|directory)|repo['\"]?\s*:|directory['\"]?\s*:)", line) or any(not _npm_public(url) for url in re.findall(r"\b(?:tarball|registry)['\"]?\s*:\s*['\"]?([^\s'\",}]+)", line))):
            out.remove(last)
            last = None
    return out


def _yarn(text: str) -> list[Package]:
    out, name = [], None
    for line in text.splitlines():
        if line[:1] not in ("", " ", "#") and line.endswith(":"):
            m = re.match(r'"?((?:@[^@/"]+/)?[^@"]+)@(?!workspace:|patch:|file:|link:|git|https?:|portal:)', line)
            name = m[1] if m else None
        elif name and (m := re.match(r'  version:? "?(\d[^"\s]*)', line)):
            out.append((name, m[1], False))
        elif name and (m := re.match(r'  resolved "([^"]+)', line)) and not _npm_public(m[1]):
            out.pop()
            name = None
    return out


def _bun(text: str) -> list[Package]:
    try:
        data = json.loads(re.sub(r",(\s*[}\]])", r"\1", text))
    except ValueError:
        data = loads_json(text)
    out = []
    for entry in (data.get("packages") or {}).values():
        m = re.match(r"((?:@[^@/]+/)?[^@]+)@(\d.*)$", str(entry[0])) if isinstance(entry, list) and entry else None
        if m and len(entry) > 1 and isinstance(entry[1], str) and _npm_public(entry[1]):
            out.append((m[1], m[2], False))
    return out


def _toml_packages(text: str, public: Callable[[dict[str, Any]], bool]) -> list[Package]:
    return [(p["name"], p["version"], False) for p in tomllib.loads(text).get("package", []) if p.get("version") and public(p)]


def _pipenv(text: str) -> list[Package]:
    data = json.loads(text)
    lists = {s.get("name"): str(s.get("url")) for s in (data.get("_meta") or {}).get("sources") or []}
    first = next(iter(lists), None)
    public = lambda e: not lists or bool(_PY_PUBLIC.match(lists.get(e.get("index", first), "")))  # noqa: E731
    return [(name, e["version"].lstrip("="), group == "develop") for group in ("default", "develop") for name, e in (data.get(group) or {}).items() if str(e.get("version", "")).startswith("==") and public(e)]


def _go(text: str) -> tuple[list[Package], set[str]]:
    replaced = set(re.findall(r"(?m)^(?:replace\s+|\t)(\S+)(?:\s+v\S+)?\s+=>", text))
    rows = re.findall(r"(?m)^(?:require\s+|\t)([\w.~-]+\.[\w.~-]+/\S+|[\w-]+\.[\w.-]+)\s+v(\d\S*)([^\n]*)$", text)
    rows = [r for r in rows if r[0] not in replaced and "=>" not in r[2]]
    return [(name, version, False) for name, version, _ in rows], {name for name, _, rest in rows if "// indirect" not in rest}


def _gem(text: str) -> tuple[list[Package], set[str]]:
    out, public, first = [], False, True
    for line in text.splitlines():
        if line[:1].strip():
            public, first = False, True
        elif line.startswith("  remote:"):                 # with several, nobody can tell which gem came from where
            public, first = (public or first) and bool(re.fullmatch(r"  remote:\s*https?://(www\.)?rubygems\.org/?\s*", line)), False
        elif public and (m := re.match(r"    ([\w.-]+) \((\d[^)-]*)", line)):
            out.append((m[1], m[2], False))
    wanted = re.search(r"(?ms)^DEPENDENCIES\n(.*?)(?:^\S|\Z)", text)
    return out, set(re.findall(r"(?m)^  ([\w.-]+)", wanted[1])) if wanted else set()


def _composer(text: str) -> list[Package]:
    data = json.loads(text)
    return [(p["name"], p["version"].lstrip("v"), group == "packages-dev") for group in ("packages", "packages-dev") for p in data.get(group) or [] if re.match(r"v?\d", p.get("version", "")) and str(p.get("notification-url")).startswith("https://packagist.org/")]


def _swift(text: str) -> list[Package]:
    data = json.loads(text)
    pins = data.get("pins") or (data.get("object") or {}).get("pins") or []
    rows = [(re.sub(r"^https?://|\.git$", "", p.get("location") or p.get("repositoryURL") or ""), (p.get("state") or {}).get("version")) for p in pins]
    return [(name, version, False) for name, version in rows if version and name.startswith("github.com/")]


def _dart(text: str) -> tuple[list[Package], set[str]]:
    rows = re.findall(r'(?m)^  (\w+):\n((?:    .*\n?)+)', text)
    found = [(name, re.search(r'    version: "?([^"\s]+)', body), body) for name, body in rows if "source: hosted" in body and not re.search(r'url: (?!"?https://(?:pub\.dev|pub\.dartlang\.org)["/\s])', body)]
    return [(name, v[1], 'direct dev' in body) for name, v, body in found if v], {name for name, _, body in found if 'dependency: "direct' in body}


def _nuget(text: str) -> tuple[list[Package], set[str]]:
    rows = [(name, e) for group in (json.loads(text).get("dependencies") or {}).values() for name, e in group.items() if e.get("resolved")]
    return [(name, e["resolved"], False) for name, e in rows], {name for name, e in rows if e.get("type") == "Direct"}


def requirements(text: str) -> tuple[list[Package], set[str], bool]:
    """Pinned lines only: a line without an exact version says nothing about what is installed. The last value says whether another tool writes this file."""
    made = bool(re.search(r"(?i)autogenerated by (pip-compile|uv)|This file was autogenerated", text[:600]))
    rows = re.findall(r"(?m)^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*==\s*([\w.!+-]+)", text)
    return [(name, version, False) for name, version in rows], {name for name, _ in rows}, made


def _uv_direct(text: str) -> set[str]:
    """What the project's own packages ask for. They are the ones that don't come from a list."""
    out: set[str] = set()
    for p in tomllib.loads(text).get("package", []):
        if not {"registry", "git", "url"} & set(p.get("source") or {}):
            for group in [p.get("dependencies") or [], *(p.get("optional-dependencies") or {}).values(), *(p.get("dev-dependencies") or {}).values()]:
                out |= {d["name"] for d in group}
    return out


def _cargo_direct(text: str) -> set[str]:
    return {d.split()[0] for p in tomllib.loads(text).get("package", []) if not p.get("source") for d in p.get("dependencies") or []}


def _wanted(folder: Path, name: str) -> set[str]:
    """The names a project's own list asks for."""
    text = read_text(folder / name, 2_000_000)
    if not text:
        return set()
    try:
        if name in ("package.json", "composer.json"):
            data = loads_json(text)
            groups = ("dependencies", "devDependencies", "optionalDependencies") if name == "package.json" else ("require", "require-dev")
            return {n for g in groups for n, spec in (data.get(g) or {}).items() if not re.match(r"(workspace|file|link|git|https?|portal|patch|catalog):", str(spec)) or str(spec).startswith("catalog:")}
        data = tomllib.loads(text)
        names = [*(data.get("project", {}).get("dependencies") or []), *[d for g in (data.get("project", {}).get("optional-dependencies") or {}).values() for d in g], *[d for g in (data.get("dependency-groups") or {}).values() for d in g if isinstance(d, str)]]
        poetry = data.get("tool", {}).get("poetry", {})
        tables = [poetry.get("dependencies") or {}, poetry.get("dev-dependencies") or {}, *[g.get("dependencies") or {} for g in (poetry.get("group") or {}).values()], data.get("packages") or {}, data.get("dev-packages") or {}]
        return {m[0] for n in names if (m := re.match(r"[A-Za-z0-9][\w.-]*", n))} | {n for t in tables if isinstance(t, dict) for n in t if n != "python"}
    except (ValueError, ConfigError, AttributeError, TypeError):
        return set()


def plain(name: str, eco: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name


def read(root: Path, folder: str, file: str, home: Path | None = None) -> dict[str, Any] | None:
    """One lock file: its packages, and which of them the project asked for itself. None when it can't be read.
    Packages that could be private are not in it, and `private` says why."""
    path = root / folder / file
    pinned = REQUIREMENTS.match(file)
    kind, eco, label = LOCKS.get(file) or ("requirements", "PyPI", "Python, with a requirements file")
    try:
        if path.stat().st_size > BIG or (text := read_text(path)) is None:
            return None
        direct: set[str] | None = None
        made, private, home = False, None, home or Path("/nonexistent")
        if pinned:
            packages, direct, made = requirements(text)
            if not packages:
                return None
        elif kind in ("go", "gem", "dart", "nuget"):
            packages, direct = {"go": _go, "gem": _gem, "dart": _dart, "nuget": _nuget}[kind](text)  # type: ignore[operator]
        elif kind == "uv" and "[[package]]" not in text and requirements(text)[0]:      # `uv pip compile` can be told to write to this name too
            (packages, direct, made), kind = requirements(text), "requirements"
        elif kind == "uv":
            packages, direct = _toml_packages(text, lambda p: (p.get("source") or {}).get("registry", "").startswith("https://pypi.org/")), _uv_direct(text)
        elif kind == "cargo":
            packages, direct = _toml_packages(text, lambda p: str(p.get("source")).endswith("rust-lang/crates.io-index") or "index.crates.io" in str(p.get("source"))), _cargo_direct(text)
        elif kind == "poetry":
            packages = _toml_packages(text, lambda p: not p.get("source"))
        else:
            packages = {"npm": _npm, "pnpm": _pnpm, "yarn": _yarn, "bun": _bun, "pipenv": _pipenv, "composer": _composer, "swift": _swift}[kind](text)
        if kind == "requirements" and packages and not all(_PY_PUBLIC.match(url) for url in _py_lists(text, root, folder, home, file)):
            packages, private = [], "It also uses a list of packages that is not public, so none of its packages were looked up"
        elif kind == "nuget" and packages and _nuget_private(root, folder, home):
            packages, private = [], "It also uses a list of packages that is not public, so none of its packages were looked up"
    except (OSError, ValueError, KeyError, TypeError, AttributeError, ConfigError, IndexError):
        return None
    return {"dir": folder, "file": file, "kind": kind, "eco": eco, "label": label, "packages": sorted(set(packages)), "direct": direct, "made": made, "members": [], "private": private, "top": _top(kind, text), "own": places(kind, text)}


def _top(kind: str, text: str) -> dict[str, str]:
    """The version of each package that the project itself uses, where the lock file says so."""
    try:
        if kind == "npm":
            return {key[13:]: str(e["version"]) for key, e in (json.loads(text).get("packages") or {}).items() if key.startswith("node_modules/") and "node_modules/" not in key[13:] and e.get("version")}
        if kind == "pnpm" and (own := re.search(r"(?ms)^importers:\n(.*?)(?=^\S|\Z)", text)) and (here := re.search(r"(?ms)^  '?\.'?:\n(.*?)(?=^  \S|\Z)", own[1])):
            return {m[1]: m[2] for m in re.finditer(r"""(?m)^      '?([^\s':]+)'?:\n        specifier: [^\n]*\n        version: '?(\d[^\s('\n]*)""", here[1])}
    except (ValueError, KeyError, TypeError, AttributeError):
        pass
    return {}


def places(kind: str, text: str) -> dict[str, str]:
    """{"where package": version} of everything the project itself asks for, for each of its parts, where the lock file says so. The same package can be in it more than once, for others."""
    out: dict[str, str] = {}
    try:
        if kind == "npm":
            every = json.loads(text).get("packages") or {}
            for part, about in every.items():
                if "node_modules/" in part:                  # only the project and its own parts. npm also puts what others need at the top
                    continue
                for name in {n for group in _SPECS for n in about.get(group) or {}}:
                    place = part
                    while (at := f"{place}/node_modules/{name}".lstrip("/")) not in every and place:
                        place = place.rpartition("/")[0]
                    if at in every and not every[at].get("link") and every[at].get("version"):
                        out[f"{part} {name}"] = str(every[at]["version"])
        elif kind == "pnpm" and (own := re.search(r"(?ms)^importers:\n(.*?)(?=^\S|\Z)", text)):
            for here in re.finditer(r"(?ms)^  (\S.*?):\n(.*?)(?=^  \S|\Z)", own[1]):
                for m in re.finditer(r"""(?m)^      ['"]?([^\s'":]+)['"]?:\n        specifier: [^\n]*\n        version: ['"]?(\d[^\s('"\n]*)""", here[2]):
                    out[f"{here[1]} {m[1]}"] = m[2]
        elif kind == "bun":
            for key, entry in (json.loads(re.sub(r",(\s*[}\]])", r"\1", text)).get("packages") or {}).items():
                if (m := re.match(r"((?:@[^@/]+/)?[^@]+)@(\d.*)$", str(entry[0]))) and m[1] == key:
                    out[f" {key}"] = m[2]
        elif kind == "cargo":
            rows, have = tomllib.loads(text).get("package", []), {}  # type: ignore[var-annotated]
            for p in rows:
                have.setdefault(p["name"], []).append(p["version"])
            for p in rows:
                for words in (d.split() for d in p.get("dependencies") or [] if not p.get("source")):
                    out[f"{p['name']} {words[0]}"] = words[1] if len(words) > 1 else have[words[0]][0]
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        return {}
    return out


def _bunfig(file: Path) -> list[tuple[str, str]]:
    try:
        table = tomllib.loads(read_text(file, 200_000) or "").get("install") or {}
        rows = [("", table.get("registry")), *(("@" + name.lstrip("@"), to) for name, to in (table.get("scopes") or {}).items())]
    except (ValueError, AttributeError):
        return []
    return [(scope, str(to.get("url") if isinstance(to, dict) else to)) for scope, to in rows if to]


def npm_lists(root: Path, folder: str, home: Path) -> tuple[set[str], bool]:
    """Which npm scopes come from a list that is not the public one, and whether names without a scope do.
    The settings of npm, pnpm, Yarn and Bun count, in the folder of the lock file, the ones above it in the project, and the home folder."""
    said = {k.partition("@")[0].lower().replace("-", "_") + "".join(k.partition("@")[1:]): v for k, v in scan_tools.env().items() if v}          # what is set for every program comes before any file. A scope can have a - in its name
    scopes = {m[1] for k, url in said.items() if (m := re.match(r"npm_config_(@[^:]+):registry$", k)) and not _npm_public(url.rstrip("/") + "/")}
    every = [url for k in ("npm_config_registry", "pnpm_config_registry", "bun_config_registry", "yarn_registry", "yarn_npm_registry_server") if (url := said.get(k))]
    plain: list[str] = []
    own = [Path(f) for k in ("npm_config_userconfig", "npm_config_globalconfig") if (f := said.get(k))]
    if any(_unread(f) for f in own):                         # nobody can tell what it says
        every += ["unread"]
    for place in [*_up(root, folder), *own, home]:
        npm, old, berry = (read_text(place if place in own else place / name, 200_000) or "" if place not in own or name == ".npmrc" else "" for name in (".npmrc", ".yarnrc", ".yarnrc.yml"))
        rows = re.findall(r"(?m)^\s*(?:(@[^:\s]+):)?registry\s*=\s*[\"']?([^\s\"']+)", npm)
        rows += re.findall(r"(?m)^\s*[\"']?(?:(@[^:\s\"']+):)?registry[\"']?\s+[\"']?(https?:[^\s\"']+)", old)
        rows += [("", url) for url in re.findall(r"(?m)^npmRegistryServer:\s*[\"']?([^\s\"']+)", berry)]
        rows += [("@" + scope, url) for scope, url in re.findall(r"(?m)^  [\"']?([\w.-]+)[\"']?:\n(?:    .*\n)*?    npmRegistryServer:\s*[\"']?([^\s\"']+)", berry)]
        rows += [*_bunfig(place / "bunfig.toml"), *_bunfig(place / ".bunfig.toml")]
        scopes |= {scope for scope, url in rows if scope and not _npm_public(url.rstrip("/") + "/")}
        plain = plain or [url for scope, url in rows if not scope]          # the closest one counts
    return scopes, any(not _npm_public(url.rstrip("/") + "/") for url in [*every, *plain])          # each tool has its own order, so one that is not public is enough


def _proven(file: Path) -> set[tuple[str, str]]:
    """The packages for which the lock file itself says that they came from the public npm list."""
    text = read_text(file, BIG) or ""
    if file.name == "yarn.lock":
        return {p[:2] for block in re.split(r"\n(?=\S)", text) if re.search(r'(?m)^  resolved "https://registry\.(npmjs\.org|yarnpkg\.com)/', block) for p in _yarn(block)}
    return {p[:2] for p in _npm(text, sure=True)} if file.name in ("package-lock.json", "npm-shrinkwrap.json") else set()


# ---- can what is installed be deleted, because the lock file brings exactly the same back?
_SPECS = ("dependencies", "devDependencies", "optionalDependencies")
_NODE_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock")
_TOOL_FILES = {".bin", ".cache", ".vite", ".vite-temp", ".package-lock.json", ".modules.yaml", ".pnpm", ".yarn-integrity", ".yarn-state.yml", ".DS_Store"}          # what installers and build tools keep beside the packages
_MADE_AGAIN = {".bin", ".cache", ".vite", ".vite-temp", ".DS_Store"}
_SETTLE = 600                                            # seconds an install can still be busy after it wrote down that it is done
_UNPACK = 120                                            # and how long one package can take to unpack
_FAR = ("https://", "http://", "git+", "git://", "ssh://")          # a file on this computer can be gone by now, and then this is the last copy


def _asked(root: Path) -> dict[str, str] | None:
    """Every package a project asks for itself, with the versions it accepts."""
    data = loads_json(read_text(root / "package.json", 5_000_000) or "0")
    if not isinstance(data, dict):
        return None
    out: dict[str, str] = {}
    for group in _SPECS:
        out |= {name: str(spec) for name, spec in (data.get(group) or {}).items()}
    return out


def held(root: Path, file: str) -> set[tuple[str, str]] | None:
    """The name and version of every package a lock file brings back, when it can be read and was made for what the project asks for now. Otherwise None."""
    try:
        path = root / file
        if file not in _NODE_LOCKS or is_dataless(path) or is_dataless(root / "package.json") or path.stat().st_size > BIG:          # one that is only in iCloud would be downloaded
            return None
        asked, text = _asked(root), path.read_bytes().decode()
        if asked is None or re.search(r"(?m)^(<<<<<<<|>>>>>>>) ", text):
            return None
        found, noted = {"yarn.lock": _held_yarn, "pnpm-lock.yaml": _held_pnpm, "bun.lock": _held_bun}.get(file, _held_npm)(text)
    except (OSError, ValueError, AttributeError, TypeError, KeyError, IndexError, ConfigError):
        return None
    if file == "yarn.lock":
        in_step = all((name, spec) in noted or (name, f"npm:{spec}") in noted for name, spec in asked.items())
    else:
        in_step = noted == asked
    return found if found and in_step else None


def _held_npm(text: str) -> tuple[set[tuple[str, str]], Any]:
    rows = json.loads(text)["packages"]                   # version 1 of this file does not say what it was made for
    out = {(entry.get("name") or key.rsplit("node_modules/", 1)[1], entry["version"]) for key, entry in rows.items() if "node_modules/" in key and entry.get("version") and (str(entry.get("resolved")).startswith(_FAR) or entry.get("inBundle"))}
    own = rows.get("") or {}
    if any(f"node_modules/{name}" not in rows for group in ("dependencies", "devDependencies") for name in own.get(group) or {} if name not in (own.get("optionalDependencies") or {})):          # npm would not install from it
        return set(), None
    return out, {name: str(spec) for group in _SPECS for name, spec in (own.get(group) or {}).items()}


def _held_yarn(text: str) -> tuple[set[tuple[str, str]], Any]:
    out, noted = set(), set()
    for block in re.split(r"\n(?=\S)", text):
        head, _, body = block.partition("\n")
        version = re.search(r'(?m)^  version:? "?([^"\s]+)', body)
        if head.startswith("#") or not head.endswith(":") or not version:
            continue
        specs = {(m[1], m[2]) for part in head[:-1].replace('"', "").split(",") if (m := re.match(r"\s*((?:@[^@/]+/)?[^@\s]+)@(.*\S)", part))}
        noted |= specs
        real = re.search(r'(?m)^  resolution: "((?:@[^@/]+/)?[^@"]+)@', body)
        if re.search(r'(?m)^  resolved "(?:https?|git)', body) or real and "@npm:" in body:
            out |= {(name, version[1]) for name in {real[1]} if name} if real else {(name, version[1]) for name, _ in specs} | {(m[1], version[1]) for _, spec in specs if (m := re.match(r"npm:((?:@[^@/]+/)?[^@]+)@", spec))}
    return out, noted


def _held_pnpm(text: str) -> tuple[set[tuple[str, str]], Any]:
    parts = {m[1]: m[2] for m in re.finditer(r"(?ms)^(\w+):[^\n]*\n(.*?)(?=^\S|\Z)", text)}
    out = {(m[1], m[2]) for m in re.finditer(r"(?m)^  '?/?((?:@[^@/\s']+/)?[^@/\s'(]+)[@/](\d[^:'(\s_]*)", parts.get("packages", ""))}
    own = parts.get("importers", "")
    here = re.search(r"(?ms)^  '?\.'?:\n(.*?)(?=^  \S|\Z)", own)
    noted = {m[1]: m[2] for m in re.finditer(r"""(?m)^      '?([^\s':]+)'?:\n        specifier: '?([^'\n]+?)'?$""", here[1])} if here else {m[1]: m[2] for m in re.finditer(r"""(?m)^  '?([^\s':]+)'?: '?([^'\n]+?)'?$""", parts.get("specifiers", ""))}
    if not here and not parts.get("specifiers"):         # a project by itself, in the form of pnpm 8
        noted = {m[1]: m[2] for group in _SPECS for m in re.finditer(r"""(?m)^  '?([^\s':]+)'?:\n    specifier: '?([^'\n]+?)'?$""", parts.get(group, ""))}
    return out, noted


def _held_bun(text: str) -> tuple[set[tuple[str, str]], Any]:
    data = json.loads(re.sub(r",(\s*[}\]])", r"\1", text))
    out = {(m[1], m[2]) for entry in data["packages"].values() if isinstance(entry, list) and entry and (m := re.match(r"((?:@[^@/]+/)?[^@]+)@(\d.*)$", str(entry[0])))}
    own = data["workspaces"][""]
    return out, {name: str(spec) for group in _SPECS for name, spec in (own.get(group) or {}).items()}


def _installed(modules: Path) -> Iterable[tuple[Path, str, str]]:
    """Every package in a node_modules folder: where it is, its name and its version. Raises ValueError at anything that no installer put there."""
    for entry in sorted(os.scandir(modules), key=lambda e: e.name):
        if entry.name in _TOOL_FILES or re.fullmatch(r"\.pnpm-workspace-state[\w-]*\.json", entry.name):
            if entry.name == ".pnpm":
                for store in os.scandir(entry.path):
                    if store.is_dir(follow_symlinks=False) and os.path.isdir(os.path.join(store.path, "node_modules")):
                        yield from _installed(Path(store.path, "node_modules"))
                    elif store.name == "node_modules":
                        yield from _installed(Path(store.path))
                    elif store.name not in ("lock.yaml", ".DS_Store"):
                        raise ValueError(store.path)
            continue
        if entry.is_symlink():                            # only the link would go
            continue
        if not entry.is_dir(follow_symlinks=False) or entry.name.startswith("."):
            raise ValueError(entry.path)
        for place in [Path(entry.path)] if not entry.name.startswith("@") else [Path(p.path) for p in os.scandir(entry.path) if p.name != ".DS_Store" and not p.is_symlink()]:
            if os.path.lexists(place / ".git"):           # somebody's own copy of the code, maybe with work in it that is nowhere else
                raise ValueError(str(place))
            about = json.loads(read_text(place / "package.json", 5_000_000) or "0")          # not one that is a pipe, or only in iCloud
            yield place, str(about["name"]), str(about["version"])
            if (place / "node_modules").is_dir() and not (place / "node_modules").is_symlink():
                yield from _installed(place / "node_modules")


def _worked_on(modules: Path) -> bool:
    """Whether anything in the packages is newer than the install itself, or than the package it is in, as when somebody changed a file in there or put one with it."""
    marks = [modules / name for name in (".package-lock.json", ".modules.yaml", ".yarn-integrity", ".yarn-state.yml")]
    done = max((m.stat().st_mtime for m in marks if m.is_file()), default=modules.stat().st_mtime) + _SETTLE

    def stop(error: OSError) -> None:
        raise error
    for place, _, _ in _installed(modules):
        until, newest = os.lstat(place / "package.json").st_mtime + _UNPACK, 0.0
        for folder, folders, names in os.walk(place, onerror=stop):
            folders[:] = [f for f in folders if f != "node_modules"]
            times = [os.lstat(os.path.join(folder, n)).st_mtime for n in names if not (folder == str(place) and n == "package.json")]
            if any(t > until for t in times):
                return True
            newest = max([newest, *times])
        if newest and until - _UNPACK > newest + _UNPACK:    # that file itself was changed later than everything it came with
            return True
    for folder, folders, names in os.walk(modules, onerror=stop):
        top = folder == str(modules)
        folders[:] = [f for f in folders if not (top and f in _MADE_AGAIN)]
        if not top and os.lstat(folder).st_mtime > done or any(os.lstat(os.path.join(folder, n)).st_mtime > done for n in names if not (top and n in _TOOL_FILES)):
            return True
    return False


def comes_back(root: Path, modules: Path) -> bool:
    """Whether installing again gives exactly the packages that are in `modules` now, so that nothing is lost when they go."""
    try:
        here = {(name, version) for _, name, version in _installed(modules)}
        return bool(here) and any(there is not None and here <= there for there in (held(root, file) for file in _NODE_LOCKS if (root / file).is_file())) and not _worked_on(modules)
    except (OSError, ValueError, KeyError, TypeError):
        return False


def parts(root: Path, files: Iterable[tuple[str, str]], home: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Every part of a project. `files` are (folder, file name) pairs. The second value names files that could not be read."""
    files, out, unread = sorted(set(files)), [], []
    for folder, name in files:
        if name in LOCKS or REQUIREMENTS.match(name):
            part = read(root, folder, name, home)
            if part:
                out.append(part)
            elif name in LOCKS:
                unread.append(f"{folder}/{name}".lstrip("./") if folder != "." else name)
    loose: dict[str, set[str]] = {}
    for folder, name in files:                               # a list without exact versions
        if REQUIREMENTS.match(name) and not any(p["dir"] == folder and (p["file"] == name or p["kind"] in _FAMILY["PyPI"]) for p in out) and re.search(r"(?m)^[A-Za-z0-9][\w.-]*(\[[^\]]*\])?\s*([<>=~!;@#]|$)", read_text(root / folder / name, 2_000_000) or ""):
            loose.setdefault("PyPI", set()).add(folder)
    for folder, name in files:
        if name not in MANIFESTS:
            continue
        eco, wanted = MANIFESTS[name], _wanted(root / folder, name) if name not in _ASKS else set(re.findall(_ASKS[name], read_text(root / folder / name, 2_000_000) or ""))
        above = [".", *["/".join(folder.split("/")[:n + 1]) for n in range(folder.count("/") + 1)]] if folder != "." else ["."]
        owner = max((p for p in out if p["kind"] in _FAMILY[eco] and p["dir"] in above), key=lambda p: len(p["dir"]) if p["dir"] != "." else 0, default=None)
        if owner:
            owner["members"].append(f"{folder}/{name}" if folder != "." else name)
            if owner["kind"] not in ("uv", "cargo", "gem", "dart"):
                owner["direct"] = (owner["direct"] or set()) | wanted
        elif wanted and not (eco == "PyPI" and any(p["kind"] == "requirements" and p["dir"] == folder for p in out)):
            loose.setdefault(eco, set()).add(folder)
    for part in out:
        eco, every = part["eco"], len(part["packages"])
        if eco == "npm":
            scopes, unlisted = npm_lists(root, part["dir"], home)
            named = [p for p in part["packages"] if p[0].split("/")[0] not in scopes]
            sure = _proven(root / part["dir"] / part["file"]) if unlisted else set()
            part["packages"] = [p for p in named if not unlisted or p[:2] in sure]
            if left := every - len(part["packages"]):
                part["private"] = f"{left} of its packages may come from a list that is not public, so {'it was' if left == 1 else 'they were'} not looked up" if part["packages"] else "It gets its packages from a list that is not the public one, so none of them were looked up"
        names = {plain(n, eco) for n in part["direct"] or ()}
        part["direct"] = sorted({p[0] for p in part["packages"] if plain(p[0], eco) in names})
    for eco, folders in sorted(loose.items()):
        out.append({"dir": min(folders, key=len), "file": None, "kind": "loose", "eco": eco, "label": {"npm": "JavaScript", "PyPI": "Python", "crates.io": "Rust", "RubyGems": "Ruby", "Pub": "Dart and Flutter", "Packagist": "PHP"}.get(eco, eco), "packages": [], "direct": [], "made": False, "members": [], "folders": len(folders)})
    return out, unread
