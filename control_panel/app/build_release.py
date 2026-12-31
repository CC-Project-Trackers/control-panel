"""Make the files a release has: the installers for Ubuntu and the Mac, and the code by itself, which the panel uses to update itself.

The code file is the same for the Mac and Ubuntu. It lists the checksum of every file it holds. `--make-public` puts the same code, and
nothing else of this project, in the folder of the project that other people get it from.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import zipfile

from .. import __version__
from ..paths import REPO_ROOT
from ..shipped import RULE_CODE, wanted
from .build_deb import build as build_deb, plain_file, tracked


def code() -> dict[str, bytes]:
    out = {str(rel): (REPO_ROOT / rel).read_bytes() for rel in tracked() if wanted(str(rel))}
    out["inventory/__init__.py"] = b""
    for name in RULE_CODE:
        out[name] = plain_file(name)
    return out


def committed() -> None:
    """A release has to be the code that is in git, because every computer compares it with that before using it."""
    done = subprocess.run(["git", "status", "--porcelain", "--", "control_panel", *RULE_CODE], cwd=REPO_ROOT, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if done.returncode or done.stdout.strip():
        raise SystemExit("A release is made from committed code, and these are not committed:\n" + (done.stdout or done.stderr))


def build(folder: Path | None = None) -> list[Path]:
    folder = folder or REPO_ROOT / "control_panel/dist"
    folder.mkdir(parents=True, exist_ok=True)
    files = code()
    about = {"name": "control-panel", "version": __version__, "files": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}}
    target = folder / f"control-panel-{__version__}.zip"
    target.unlink(missing_ok=True)                           # a new file, and not one that a link with this name leads to
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as pack:
        for name, data in {"release.json": json.dumps(about, indent=1).encode(), **files}.items():
            pack.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), data, zipfile.ZIP_DEFLATED)
    return [build_deb(folder), target]
