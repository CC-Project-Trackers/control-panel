"""Things about an MCP server's settings that are worth knowing: keys written in the file, code that is not tied to one
version, and addresses without encryption. Reports names only, never values."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import re
import stat
import subprocess
from typing import Any
from urllib.parse import urlsplit

from . import system
from .apps import canonical, which
from .paths import P, inside
from .redact import in_header, in_urls, is_reference, looks_secret, says_it, sensitive_name, without_keys

_REFERENCE = re.compile(r"^(?:[A-Za-z]+\s+)?(?:\$\{[^}]+\}|\$[A-Za-z_]\w*|\{(?:env|file):[^}]+\}|op://.+|)$")      # ${TOKEN}, Bearer ${TOKEN}, {env:TOKEN}, op://…
_VALUE_FLAGS = {"npm": {"-c", "--call", "--registry", "-w", "--workspace", "--prefix", "--cache"},
                "uv": {"--python", "-p", "--with", "--index-url", "--index", "--extra-index-url", "--env-file", "--directory", "--refresh-package", "--cache-dir", "--color"}}
_DOCKER_VALUES = {"-e", "--env", "-v", "--volume", "--mount", "--name", "--network", "--net", "-p", "--publish", "--env-file", "-w", "--workdir", "--entrypoint",
                  "--platform", "-u", "--user", "-l", "--label", "--add-host", "--memory", "-m", "--cpus", "--pull"}


def plain_keys(server: dict[str, Any]) -> list[str]:
    """Where a key or token is written out in full, by name."""
    out = []
    for field, what in (("env", "variable"), ("headers", "header")):
        for name, value in server[field].items():
            value = str(value)
            if _is_key(name, value) or what == "header" and in_header(name, value) or any(in_urls(value)):
                out.append(f"{name} ({what})")
    before, plain = "", lambda word: re.match(r"--?[\w-]+", word)  # noqa: E731 - only the option itself: a password can stand right behind it
    for arg in server["args"]:
        name, eq, value = arg.partition("=")
        if eq and _is_key(name, value):
            out.append(f"{name} (argument)")
        elif not eq and (len(arg) >= 6 and not _REFERENCE.match(arg) and looks_secret(arg) or before.startswith("-") and not arg.startswith("-") and _is_key(before.lstrip("-"), arg)):
            out.append(f"{option[0]} (argument)" if (option := plain(before)) else "an argument")
        elif any(in_urls(arg)):
            out.append(f"an address in {option[0]}" if (option := plain(arg) or plain(before)) else "an address in the arguments")
        before = arg
    if any(in_urls(str(server["url"] or ""))):
        out.append("the web address")
    return out


def _is_key(name: str, value: str) -> bool:
    return says_it(name, value) or len(value) >= 6 and not _REFERENCE.match(value) and not is_reference(value) and (sensitive_name(name) or looks_secret(value))


def package(server: dict[str, Any], *, pinned_too: bool = False) -> dict[str, Any] | None:
    """The package a server downloads and runs when it is not tied to one version: {"manager", "name", "index"}.

    `index` is its place in the arguments. `manager` is None when the panel can't pin it by itself.
    """
    words = [os.path.basename(str(server["command"] or "")), *server["args"]]
    skip = 1
    if words[0] in ("npx", "bunx", "pnpx"):
        kind = "npm"
    elif words[0] == "uvx":
        kind = "uv"
    elif words[:3] == ["uv", "tool", "run"]:
        kind, skip = "uv", 3
    elif words[:2] in (["npm", "exec"], ["pnpm", "dlx"], ["yarn", "dlx"], ["bun", "x"], ["npm", "x"]):
        kind, skip = "npm", 2
    elif words[:2] == ["pipx", "run"]:
        kind, skip = "uv", 2
    elif words[0] in ("docker", "podman") and "run" in words[1:3]:
        return _image(words)
    else:
        return None
    index, i = None, skip
    while i < len(words):
        word = words[i]
        name, eq, value = word.partition("=")
        if name in ("--from", "--spec") or (kind == "npm" and name in ("--package", "-p")):
            if eq:
                return {"manager": None, "name": without_keys(value)} if pinned_too or not _exact(kind, value) else None
            index = i + 1
            break
        if word.startswith("-") and word != "--":
            i += 2 if word in _VALUE_FLAGS[kind] else 1
            continue
        if word != "--":
            index = i
            break
        i += 1
    if index is None or index >= len(words):
        return None
    spec = words[index]
    if spec.startswith((".", "/", "~", "$", "file:")) or _exact(kind, spec) and not pinned_too:
        return None
    if "://" in spec or "git+" in spec or spec.count("/") > (1 if spec.startswith("@") else 0):
        return None if re.search(r"[@#][0-9a-f]{40}$", spec) else {"manager": None, "name": spec.split("@")[0] if "://" not in spec else without_keys(spec)}
    name = re.sub(r"(?<=.)@[^/]*$", "", spec) if kind == "npm" else re.sub(r"(@.*|[<>=!~].*)$", "", spec)
    return {"manager": kind, "name": name, "index": index - 1}


def _exact(kind: str, spec: str) -> bool:
    return bool(re.search(r"(?<=.)@v?\d+\.\d+\.\d+[\w.+-]*$" if kind == "npm" else r"(==|@)\d+(\.\d+)*[\w.+-]*$", spec))


def _image(words: list[str]) -> dict[str, Any] | None:
    i = words.index("run") + 1
    while i < len(words) and words[i].startswith("-"):
        i += 2 if words[i] in _DOCKER_VALUES else 1
    if i >= len(words):
        return None
    image = words[i]
    tag = image.rsplit("/", 1)[-1].partition(":")[2]
    return None if "@sha256:" in image or re.match(r"v?\d", tag) else {"manager": None, "name": image}          # "latest", "stable" and "alpine" lead to another image every time


def on_this_computer(url: str) -> bool:
    """Whether an address leads to this computer itself. Read as an address: "localhost.example.com" and "127.example.com" are somebody else's."""
    try:
        host = (urlsplit(url).hostname or "").rstrip(".")
        return host == "localhost" or host.endswith(".localhost") or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def in_the_open(url: str) -> bool:
    """Whether what is sent to an address goes over a network without encryption."""
    return url.lower().startswith("http://") and not on_this_computer(url) and not re.match(r"(?i)http://host\.docker\.internal(?=[:/?#]|$)", url)          # one that can't be read as an address counts too


def risks(entry: dict[str, Any]) -> dict[str, Any] | None:
    server = canonical(entry)
    out: dict[str, Any] = {}
    if keys := plain_keys(server):
        out["keys"] = keys
    if found := package(server):
        out["unpinned"] = {"name": found["name"], "canPin": bool(found["manager"])}
    if in_the_open(str(server["url"] or "")):
        out["unencrypted"] = True
    return out or None


def exposure(placements: list[dict[str, Any]]) -> None:
    """For files that hold keys: can other accounts on this Mac read them, and does git keep them?"""
    known: dict[str, dict[str, bool]] = {}
    for p in placements:
        keys = (p.get("risks") or {}).get("keys")
        if not keys:
            continue
        path = p["path"]
        if path not in known:
            known[path] = {"open": _open_to_others(path), "git": _in_git(path)}
        p["risks"] |= {name: True for name, value in known[path].items() if value}


def _open_to_others(path: str) -> bool:
    """Every folder on the way down has to let other accounts in, and the file itself has to be readable."""
    try:
        if not stat.S_IMODE(os.stat(path).st_mode) & 0o044 & _others(path):
            return False
        folder = Path(os.path.realpath(path)).parent
        while folder != P.home.parent and folder != folder.parent:
            if not stat.S_IMODE(folder.stat().st_mode) & 0o011 & _others(folder):
                return False
            folder = folder.parent
        return True
    except OSError:
        return False


def _others(path: str | Path) -> int:
    """Which permissions let other people in. On Ubuntu every account has a group with nobody else in it, so what the group may do says nothing there."""
    if system.LINUX:
        import grp
        import pwd
        try:
            group = grp.getgrgid(os.stat(path).st_gid)
            if group.gr_name == pwd.getpwuid(os.getuid()).pw_name and not set(group.gr_mem) - {group.gr_name}:
                return 0o007
        except KeyError:
            pass
    return 0o077


def _in_git(path: str) -> bool:
    """Whether git keeps this file. For a link that is about the file it leads to, because that is where the key is."""
    path = os.path.realpath(path)
    folder, git = os.path.dirname(path), which("git")
    if not git or not any((parent / ".git").exists() for parent in Path(path).parents if inside(parent, P.home)):
        return False
    try:
        return subprocess.run([git, "-c", "core.fsmonitor=false", "-C", folder, "ls-files", "--error-unmatch", "--", os.path.basename(path)], capture_output=True, timeout=10,
                              stdin=subprocess.DEVNULL, env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"}).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
