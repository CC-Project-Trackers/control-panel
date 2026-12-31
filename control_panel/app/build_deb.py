"""Make the file that installs the panel on Ubuntu, on any computer with Python. It is a normal .deb package.

A .deb is three files in an `ar` archive: a version, the package's description, and the files it puts in place.
"""

from __future__ import annotations

import gzip
import hashlib
import io
from pathlib import Path
import subprocess
import tarfile
import time

from .. import __version__
from ..paths import REPO_ROOT
from ..shipped import RULE_CODE

HERE = Path(__file__).parent
ROOT = "usr/share/control-panel"
LEFT_OUT = {"main.swift", "build.py", "build_deb.py", "build_mac.py", "build_public.py", "build_release.py", "mac_rules.json", "Open Control Panel.command", ".DS_Store"}          # only useful on a Mac or for making the package
CONTROL = """Package: control-panel
Version: {version}
Section: utils
Priority: optional
Architecture: all
Maintainer: Control Panel <control-panel@localhost>
Installed-Size: {size}
Depends: python3 (>= 3.11), python3-gi, gir1.2-gtk-3.0, gir1.2-webkit2-4.1, libsecret-tools, libnotify-bin, openssl, iproute2, pkexec, procps, xdg-utils, libglib2.0-bin
Recommends: git, gh, bubblewrap, gnome-keyring, gir1.2-ayatanaappindicator3-0.1
Description: See and manage AI tools, developer tools and apps
 Shows every skill, MCP server, plugin, developer tool and app on this
 computer: what it is, where it is and what uses it. It can also install,
 update and remove them, and undo most changes.
 .
 It only runs on this computer and needs no account.
"""
MENU = """[Desktop Entry]
Type=Application
Name=Control Panel
Comment=See and manage AI tools, developer tools and apps
Exec=/usr/bin/control-panel --window
Icon=control-panel
Terminal=false
Categories=Utility;
Keywords=skills;mcp;servers;plugins;apps;packages;updates;
StartupNotify=true
StartupWMClass=control-panel
"""
COMMAND = f"""#!/usr/bin/python3 -I
import sys
sys.path.insert(0, "/{ROOT}")
sys.dont_write_bytecode = True
from control_panel.__main__ import main
sys.exit(main())
"""
COPYRIGHT = "Shared as it is, without any warranty. It comes from https://github.com/CC-Project-Trackers/control-panel\n"


def tracked() -> list[Path]:
    """The panel's files that are in git. A note, a key or an experiment that only lies in the folder must never travel along."""
    done = subprocess.run(["git", "ls-files", "-z", "-s", "--", "control_panel"], cwd=REPO_ROOT, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if done.returncode or not done.stdout:
        raise SystemExit("This can only be made from the project’s own folder, with git")
    out = []
    for row in filter(None, done.stdout.split("\0")):
        about, _, name = row.partition("\t")
        rel = Path(name)
        if about.startswith("120000") or any((REPO_ROOT / p).is_symlink() for p in (rel, *rel.parents)):
            raise SystemExit(f"{name} is a link, so nothing was made")
        if (REPO_ROOT / rel).is_file():
            out.append(rel)
    return sorted(out)


def plain_file(name: str) -> bytes:
    path = REPO_ROOT / name
    if any((REPO_ROOT / p).is_symlink() for p in (Path(name), *Path(name).parents)):
        raise SystemExit(f"{name} is a link, so nothing was made")
    return path.read_bytes()


def files() -> dict[str, bytes]:
    """What goes where. The Mac's inventory and rules stay behind: only the code that applies rules comes along."""
    out = {}
    for rel in tracked():
        if rel.name not in LEFT_OUT and not {"tests", ".claude"} & set(rel.parts) and rel.suffix in (".py", ".js", ".css", ".html", ".svg", ".json"):
            out[f"{ROOT}/{rel}"] = (REPO_ROOT / rel).read_bytes()
    out[f"{ROOT}/inventory/__init__.py"] = b""
    for name in RULE_CODE:
        out[f"{ROOT}/{name}"] = plain_file(name)
    out["usr/bin/control-panel"] = COMMAND.encode()
    out["usr/share/applications/control-panel.desktop"] = MENU.encode()
    out["usr/share/icons/hicolor/scalable/apps/control-panel.svg"] = (REPO_ROOT / "control_panel/static/icon.svg").read_bytes()
    out["usr/share/doc/control-panel/copyright"] = COPYRIGHT.encode()
    return out


def _tar(entries: dict[str, bytes], *, programs: set[str] = frozenset()) -> bytes:  # type: ignore[assignment]
    raw, now = io.BytesIO(), int(time.time())
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tar:
        folders = sorted({str(p) for name in entries for p in Path(name).parents if str(p) != "."})
        for name in ["", *folders]:
            info = tarfile.TarInfo(f"./{name}")
            info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, now
            info.uname = info.gname = "root"
            tar.addfile(info)
        for name, data in entries.items():
            info = tarfile.TarInfo(f"./{name}")
            info.mtime, info.size, info.mode = now, len(data), 0o755 if name in programs else 0o644
            info.uname = info.gname = "root"
            tar.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), 9, mtime=0)


def _ar(members: list[tuple[str, bytes]]) -> bytes:
    out = b"!<arch>\n"
    for name, data in members:
        out += f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode() + data + (b"\n" if len(data) % 2 else b"")
    return out


def build(folder: Path | None = None) -> Path:
    content = files()
    control = {"control": CONTROL.format(version=__version__, size=sum(len(d) for d in content.values()) // 1024 + 1).encode(),
               "md5sums": "".join(f"{hashlib.md5(d, usedforsecurity=False).hexdigest()}  {n}\n" for n, d in content.items()).encode()}
    folder = folder or REPO_ROOT / "control_panel/dist"
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"control-panel_{__version__}_all.deb"
    target.unlink(missing_ok=True)
    target.write_bytes(_ar([("debian-binary", b"2.0\n"), ("control.tar.gz", _tar(control)), ("data.tar.gz", _tar(content, programs={"usr/bin/control-panel"}))]))
    return target
