"""Put the program, and nothing else of this project, in the folder of the project that other people get it from.

This project also holds the inventory of its owner's Mac. The other one starts without any of that, also in its history: it only ever gets
a copy of the files a release is made of, with a page that says how to install it.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess

from .. import guard, system
from ..paths import P
from ..selfupdate import REPO
from .build_release import code

HERE = Path(__file__).parent


def _git(folder: Path, *args: str) -> str:
    done = subprocess.run(["git", "-C", str(folder), *args], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if done.returncode:
        raise SystemExit(f"git said: {(done.stderr or done.stdout).strip()[-300:]}")
    return done.stdout.strip()


def _said(*argv: str) -> str:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def personal() -> set[str]:
    """Words that say whose computer this is. None of them may be in what others get."""
    mail = _said("git", "config", "user.email")
    name, _, domain = mail.partition("@")
    company = set() if re.search(r"(^|\.)(noreply\.github|gmail|icloud|me|outlook|hotmail|live|yahoo|proton(mail)?)\.", domain) else {domain.partition(".")[0]}
    words = {P.home.name, _said("git", "config", "user.name"), mail, name.rpartition("+")[2], *company, system.machine()[0], *guard.folders("project_folders"), *guard.folders("older_folders")}
    return {w.lower() for w in words if len(w) > 3}


def check(files: dict[str, bytes], words: set[str]) -> None:
    for name, data in files.items():
        text = f"{name}\n{data.decode('utf-8', errors='replace')}"
        if found := next((w for w in sorted(words) if re.search(rf"(?<![a-z0-9]){re.escape(w)}(?![a-z0-9])", text.lower())), None):
            raise SystemExit(f"{name} has “{found}” in it, which says whose computer this is, so nothing was put there")
        if re.search(r"/(?:Users|home)/(?!linuxbrew\b|Shared\b)[A-Za-z][\w.-]*/", text):
            raise SystemExit(f"{name} names somebody’s home folder, so nothing was put there")


def build(target: str) -> Path:
    folder = Path(os.path.abspath(target))
    if not (folder / ".git").is_dir() or not re.search(rf"[/:]{re.escape(REPO)}(?:\.git)?$", _git(folder, "remote", "get-url", "origin")):
        raise SystemExit(f"{folder} is not a copy of github.com/{REPO}")
    if _git(folder, "status", "--porcelain"):
        raise SystemExit(f"{folder} has changes that are not committed")
    files = {**code(), "README.md": (HERE / "public.md").read_bytes(), ".gitignore": b"__pycache__/\n.DS_Store\ncontrol_panel/dist/\n"}
    check(files, personal())
    for entry in folder.iterdir():                           # all of it is in git there, as was just looked up
        if entry.name != ".git":
            shutil.rmtree(entry) if entry.is_dir() and not entry.is_symlink() else entry.unlink()
    for name, data in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o755 if path.suffix == ".command" else 0o644)
    return folder
