"""Show how two copies of a skill, agent, command or rule differ, file by file."""

from __future__ import annotations

import difflib
import os
from pathlib import Path
from typing import Any

from .paths import read_text
from .redact import hide, way

LIMIT, MOST = 400_000, 1500


def files(root: str | Path) -> dict[str, Path]:
    root = Path(os.path.realpath(root))
    if root.is_file():
        return {"": root}
    return {str(f.relative_to(root)): f for f in sorted(root.rglob("*")) if (f.is_file() or f.is_symlink()) and f.name != ".DS_Store" and ".git" not in f.relative_to(root).parts}


def same(a: str | Path, b: str | Path) -> bool:
    left, right = files(a), files(b)
    return left.keys() == right.keys() and all((one := _bytes(left[n])) is not None and one == _bytes(right[n]) and _way(left[n]) == _way(right[n]) for n in left)


def _bytes(path: Path) -> bytes | None:
    """None when it can't be read, which is not the same as empty. A link to a folder, or to nowhere, has nothing of its own: where it leads is compared."""
    try:
        if path.is_symlink() and not path.is_file():
            return b""
        return path.read_bytes()
    except OSError:
        return None


def _way(path: Path) -> str | None:
    """What is not in the contents: where a link leads, and whether it can be run as a program."""
    try:
        return f"a link to {os.readlink(path)}" if path.is_symlink() else "a program that can be run" if path.stat().st_mode & 0o111 else "an ordinary file"
    except OSError:
        return None


def compare(a: str | Path, b: str | Path) -> list[dict[str, Any]]:
    """What b has that a does not, and the other way round."""
    left, right, out = files(a), files(b), []
    for name in sorted({*left, *right}, key=lambda n: (n != "SKILL.md", n)):
        title = name or os.path.basename(str(a))
        if name not in right:
            out.append({"file": title, "state": "only-first"})
        elif name not in left:
            out.append({"file": title, "state": "only-second"})
        else:
            one, two, notes = _bytes(left[name]), _bytes(right[name]), []
            if one is None or two is None:
                out.append({"file": title, "state": "differs", "lines": None, "note": "It can’t be read, so whether it is the same is not known."})
                continue
            if name and _way(left[name]) != _way(right[name]):
                notes.append(f"It is {_way(left[name])} in the first and {_way(right[name])} in the second.")
            lines = _diff(left[name], right[name]) if one != two else None
            if lines and len(lines) > MOST:
                notes.append(f"There are {len(lines) - MOST:,} more lines with differences that are not shown.")
            if one != two and max(len(one), len(two)) > LIMIT:
                notes.append("The file is very long, and only its first part was compared line by line.")
            if one != two or notes:
                out.append({"file": title, "state": "differs", "lines": lines and lines[:MOST], **({"note": " ".join(notes)} if notes else {})})
    return out


def _diff(a: Path, b: Path) -> list[str] | None:
    one, two = read_text(a, LIMIT), read_text(b, LIMIT)
    if one is None or two is None or "\0" in one + two:
        return None
    one, two = hide(one, **way(a.name)), hide(two, **way(b.name))          # before it is cut into lines, because a key can take up several
    lines = [line for line in difflib.unified_diff(one.splitlines(), two.splitlines(), n=2, lineterm="")][2:]
    return lines or [" (Only a key or password in it differs, or how its lines end. Those are not shown.)"]


__all__ = ["compare", "files", "same"]
