"""The app menu on Ubuntu: every .desktop file, which is what gives an app its name and icon."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shlex
import threading
import time
from typing import Any

from .paths import P

_lock = threading.Lock()
_kept: tuple[float, str, dict[str, dict[str, Any]]] = (0.0, "", {})


def folders() -> list[Path]:
    """Later ones win, as on the desktop itself."""
    shared = ["/var/lib/flatpak/exports/share/applications", "/var/lib/snapd/desktop/applications", "/usr/share/applications", "/usr/local/share/applications"]
    return [*(Path(f) for f in shared if P.real_home), P.expand(".local/share/flatpak/exports/share/applications"), P.expand(".local/share/applications")]


def read(path: Path) -> dict[str, str]:
    """The main part of one file, without its translations."""
    out: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8", errors="replace")[:200_000].splitlines()
    except OSError:
        return out
    here = False
    for line in lines:
        if line.startswith("["):
            here = line.strip() == "[Desktop Entry]"
        elif here and not line.startswith("#"):
            key, equals, value = line.partition("=")
            if equals and "[" not in key:
                out.setdefault(key.strip(), value.strip())
    return out


def program(entry: dict[str, str]) -> str | None:
    """The first word of its command that is a program, past things like `env NAME=value`."""
    try:
        words = shlex.split(entry.get("Exec") or "")
    except ValueError:
        return None
    if words and os.path.basename(words[0]) == "env":
        words = [w for w in words[1:] if not re.match(r"[A-Za-z_]\w*=|-", w)]
    return words[0] if words else None


def shown(entry: dict[str, str]) -> bool:
    only, never = (set(filter(None, entry.get(k, "").split(";"))) for k in ("OnlyShowIn", "NotShowIn"))
    return entry.get("Type", "Application") == "Application" and bool(entry.get("Name")) and "true" not in (entry.get("NoDisplay"), entry.get("Hidden")) \
        and (not only or bool(only & {"GNOME", "Unity", "ubuntu"})) and not never & {"GNOME", "Unity", "ubuntu"}


def entries(*, fresh: bool = False) -> dict[str, dict[str, Any]]:
    """{file name: {"path", "name", "about", "program", "snap", "flatpak"}} for the apps a person sees in the menu."""
    global _kept
    with _lock:
        if not fresh and _kept[1] == str(P.home) and time.monotonic() - _kept[0] < 5:
            return _kept[2]
        out: dict[str, dict[str, Any]] = {}
        for folder in folders():
            for file in sorted(folder.glob("*.desktop")) if folder.is_dir() else ():
                entry = read(file)
                if not entry:
                    continue
                out.pop(file.name, None)
                if shown(entry):
                    out[file.name] = {"path": str(file), "name": entry["Name"], "about": entry.get("Comment") or entry.get("GenericName") or "", "program": program(entry),
                                      "snap": entry.get("X-SnapInstanceName") or None, "flatpak": entry.get("X-Flatpak") or None, "exec": entry.get("Exec") or ""}
        _kept = (time.monotonic(), str(P.home), out)
        return out


def forget() -> None:
    global _kept
    _kept = (0.0, "", {})


def names() -> set[str]:
    return {e["name"].lower() for e in entries().values()}
