"""Make the file that others download for a Mac: a disk image with "Mac Control Panel.app", which holds the panel and a Python to run it with.

It runs on Macs with an Apple and with an Intel processor. It is signed without a paid Apple developer account, so macOS warns the first time
somebody opens it; README.md says what to press.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from urllib.request import urlopen

from .. import __version__
from ..paths import REPO_ROOT
from . import build
from .build_release import code

# Python as Astral builds it for uv, which runs from any folder. The fingerprints are the ones GitHub has on record for this release.
PYTHON, RELEASE = "3.14.11", "20261215"
FILES = {"arm64": ("aarch64", "31560ea435133f1f81691492e56a84471e618ce242a835eb87e24c79c57c993c"),
         "x86_64": ("x86_64", "9e108fdb39f20ebcd1e618c3ece8d34e9b98731429e5f81729c867e94604b191")}
# What the panel never uses: windows made with Tk, the editor that comes with Python, installing packages, and tests.
LEFT_OUT = ("include", "share", "lib/pkgconfig", "lib/itcl*", "lib/libtcl*", "lib/tcl*", "lib/tk*", "lib/thread*", "lib/*.tbd.in", "lib/libpython*", *(f"lib/python3.*/{part}" for part in (
    "idlelib", "tkinter", "turtledemo", "turtle.py", "ensurepip", "site-packages/*", "config-*", "pydoc_data", "test", "lib-dynload/_tkinter.*", "lib-dynload/_xxtestfuzz.*", "lib-dynload/xxsubtype.*")))
READ_ME = """How to install Mac Control Panel

1. Drag Mac Control Panel onto the Applications folder next to it.
2. Open it from your Applications folder. macOS says that it could not check
   the app, because it does not come from a registered Apple developer.
   Press Done.
3. Open System Settings, then Privacy & Security. Scroll down to Security and
   press Open Anyway next to Mac Control Panel. macOS asks for your password.

You only do this once. After that it opens like any other app, and it updates
itself.
"""


def _python(kind: str, target: Path) -> None:
    """A downloaded Python, checked and without the parts the panel does not use."""
    triple, sha = FILES[kind]
    name = f"cpython-{PYTHON}+{RELEASE}-{triple}-apple-darwin-install_only_stripped.tar.gz"
    kept = REPO_ROOT / "control_panel/dist" / name
    data = kept.read_bytes() if kept.is_file() else b""
    if hashlib.sha256(data).hexdigest() != sha:
        with urlopen(f"https://github.com/astral-sh/python-build-standalone/releases/download/{RELEASE}/{name.replace('+', '%2B')}", timeout=300) as reply:
            data = reply.read(80_000_000)
        if hashlib.sha256(data).hexdigest() != sha:
            raise SystemExit(f"{name} is not the file that was checked, so nothing was made")
        kept.parent.mkdir(parents=True, exist_ok=True)
        kept.write_bytes(data)
    with TemporaryDirectory(dir=target.parent) as tmp:
        with tarfile.open(kept) as pack:
            pack.extractall(tmp, filter="data")
        for pattern in LEFT_OUT:
            for path in Path(tmp, "python").glob(pattern):
                shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
        for path in Path(tmp, "python/bin").iterdir():
            if path.name not in ("python3", f"python{PYTHON.rpartition('.')[0]}"):          # pip and the like, which name the folder they were made in
                path.unlink()
        Path(tmp, "python").rename(target)


def _programs(folder: Path) -> list[Path]:
    """Every program and library file, which macOS only runs when it is signed."""
    return [p for p in sorted(folder.rglob("*")) if p.is_file() and not p.is_symlink() and p.open("rb").read(4) in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")]


def app(tmp: Path) -> Path:
    bundle = build.make(tmp, {"PanelPython": PYTHON}, tuple(FILES))
    inside = bundle / "Contents/Resources"
    for name, data in code().items():
        path = inside / "panel" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    (inside / "panel/control_panel/Open Control Panel.command").chmod(0o755)
    for kind in FILES:
        _python(kind, inside / f"python-{kind}")
    # Compiled now, because nothing may be written into the app later. By content, since the times of files change on the way.
    own = inside / f"python-{platform.machine()}/bin/python3"
    build._run(str(own), "-I", "-m", "compileall", "-q", "--invalidation-mode", "unchecked-hash", "-s", str(inside), str(inside))
    for path in _programs(inside):
        build._run("codesign", "--force", "--sign", "-", str(path))
    build._run("codesign", "--force", "--sign", "-", str(bundle))
    build._run("codesign", "--verify", "--deep", "--strict", str(bundle))
    return bundle


def make(folder: Path | None = None) -> Path:
    build.tools()
    folder = folder or REPO_ROOT / "control_panel/dist"
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"Mac-Control-Panel-{__version__}.dmg"
    with TemporaryDirectory() as tmp:
        shelf = Path(tmp) / "shelf"
        shelf.mkdir()
        app(Path(tmp)).rename(shelf / f"{build.NAME}.app")
        (shelf / "Applications").symlink_to("/Applications")
        (shelf / "How to install.txt").write_text(READ_ME, encoding="utf-8")
        target.unlink(missing_ok=True)
        done = subprocess.run(["hdiutil", "create", "-volname", build.NAME, "-srcfolder", str(shelf), "-fs", "APFS", "-format", "ULFO", "-ov", str(target)], capture_output=True, text=True, stdin=subprocess.DEVNULL)
        if done.returncode or not target.is_file():
            raise SystemExit(f"The disk image could not be made: {(done.stderr or done.stdout).strip()[-600:]}")
    os.chmod(target, 0o644)
    return target
