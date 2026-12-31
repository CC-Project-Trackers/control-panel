"""Build "Mac Control Panel.app" from main.swift, so the panel opens from the Dock like any other app.

The one made here is for this Mac and runs the panel from this folder. build_mac.py makes the one that others download.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
from tempfile import TemporaryDirectory, mkdtemp
from typing import Any

from .. import __version__
from ..paths import BASE, P

NAME = "Mac Control Panel"
ID = "local.mac-control-panel"
SINCE = "14.0"                                            # the oldest macOS it runs on
HERE = Path(__file__).parent


def source(folder: Path) -> str:
    """Tells whether the app would come out differently: it is made from these two files."""
    return hashlib.sha256((folder / "main.swift").read_bytes() + (folder / "build.py").read_bytes()).hexdigest()


def _run(*argv: str) -> None:
    done = subprocess.run(argv, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if done.returncode:
        raise SystemExit(f"{Path(argv[0]).name} failed:\n{(done.stderr or done.stdout).strip()[-1500:]}")


def tools() -> None:
    if not shutil.which("swiftc"):
        raise SystemExit("Building the app needs Apple’s command line tools. Install them with: xcode-select --install")


def make(tmp: Path, about: dict[str, Any], kinds: tuple[str, ...] = ()) -> Path:
    """The app without a signature. `kinds` are the processors it is for; none is the one of this Mac."""
    bundle, icons = tmp / f"{NAME}.app", tmp / "icon.iconset"
    program = bundle / "Contents/MacOS/control-panel"
    for part in (program.parent, bundle / "Contents/Resources", icons):
        part.mkdir(parents=True)
    swift = ("swiftc", "-O", "-swift-version", "5", "-module-cache-path", f"{tmp}/modules", str(HERE / "main.swift"), "-o")
    if kinds:
        for kind in kinds:
            _run(*swift, f"{tmp}/{kind}", "-target", f"{kind}-apple-macosx{SINCE}")
        _run("lipo", "-create", *(f"{tmp}/{kind}" for kind in kinds), "-output", str(program))
    else:
        _run(*swift, str(program))
    _run(str(program), "--draw-icon", str(HERE.parent / "static/icon.svg"), str(icons))
    _run("iconutil", "-c", "icns", "-o", str(bundle / "Contents/Resources/icon.icns"), str(icons))
    why = "The panel looks for skills and servers in your older projects when you ask it to."
    (bundle / "Contents/Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": ID, "CFBundleName": NAME, "CFBundleDisplayName": NAME, "CFBundleExecutable": program.name, "CFBundleIconFile": "icon",
        "CFBundlePackageType": "APPL", "CFBundleShortVersionString": __version__, "CFBundleVersion": __version__, "LSMinimumSystemVersion": SINCE,
        "NSHighResolutionCapable": True, "NSAppTransportSecurity": {"NSAllowsLocalNetworking": True},
        "PanelSource": source(HERE),
        "NSLocalNetworkUsageDescription": "Only used when you connect your other computer to this panel.",
        "NSDesktopFolderUsageDescription": why, "NSDocumentsFolderUsageDescription": why, "NSDownloadsFolderUsageDescription": why, **about,
    }))
    return bundle


def build(folder: Path | None = None) -> Path:
    tools()
    folder = folder or P.home / "Applications"
    target = folder / f"{NAME}.app"
    if target.exists():
        info = target / "Contents/Info.plist"
        if not info.exists() or plistlib.loads(info.read_bytes()).get("CFBundleIdentifier") != ID:
            raise SystemExit(f"{target} is something else, so it was left alone")
    with TemporaryDirectory() as tmp:
        bundle = make(Path(tmp), {"PanelFolder": str(BASE)})
        _run("codesign", "--force", "--sign", "-", str(bundle))
        folder.mkdir(parents=True, exist_ok=True)
        aside = Path(mkdtemp(prefix=f".{NAME}.", dir=folder))          # made for this, so nothing of anybody else's is in it
        fresh, old = aside / "new.app", aside / "old.app"
        try:
            shutil.copytree(bundle, fresh, symlinks=True)      # swapped in one go, so an app that is open keeps its own files
            if target.exists():
                target.rename(old)
            try:
                fresh.rename(target)
            except OSError as error:
                if old.exists() and not os.path.lexists(target):
                    old.rename(target)
                raise SystemExit(f"The new app could not be put in place ({error.strerror}), so the one you had stays") from error
        finally:
            if not old.exists() or target.exists():            # never the only copy that is left
                shutil.rmtree(aside, ignore_errors=True)
    return target
