"""Which copy of the panel runs. An update is put next to the one that is there, so going back is only a matter of choosing.

The copy that came with the computer (the project folder on a Mac, the Ubuntu package) always starts first. When a newer copy has
been downloaded, it hands over to that one. A new copy that does not get as far as showing its page is given up by itself.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import sys
from typing import Any

from . import __version__, system
from .paths import BASE, P, REPO_ROOT, private_dir, write_private

BOOT = "import sys; sys.path.insert(0, sys.argv.pop(1)); sys.dont_write_bytecode = True; from control_panel.__main__ import main; sys.exit(main())"
TRIES = 2                                                # how often a new copy may start without showing its page


def order(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", version)[:3])


def home() -> Path:
    return P.state / "versions"


def folder(version: str) -> Path:
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("not a version")
    return home() / version


def read() -> dict[str, Any]:
    try:
        data = json.loads((home() / "use.json").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write(data: dict[str, Any]) -> None:
    private_dir(P.state)
    file = private_dir(home()) / "use.json"
    write_private(file, json.dumps(data))


def usable(version: Any) -> bool:
    try:
        place = folder(str(version))
    except ValueError:
        return False
    return (place / "release.json").is_file() and (place / "control_panel/__main__.py").is_file()


def command(place: Path, *args: str) -> list[str]:
    """How a downloaded copy is started."""
    return [sys.executable, "-I", "-c", BOOT, str(place), *args]


def choose(own: str, *, count: bool, window: bool = False) -> str | None:
    """The downloaded version to run, or None for the one that came with the computer (`own`)."""
    data = read()
    use = data.get("use")
    if not use or not usable(use) or order(use) <= order(own):            # the same version came with the computer meanwhile, for example by git
        return None
    kind = "opens" if window and data.get("window") != use else "tries" if count and not window and not data.get("works") else None          # Ubuntu's window has to prove itself too
    if kind:
        data[kind] = data.get(kind, 0) + 1
        if data[kind] > TRIES:
            before = data.get("before")
            to = before if usable(before) and order(before) >= order(own) else None
            write({"use": to, "works": True, "bad": [*data.get("bad", []), use], "went_back": {"from": use, "to": to or own}})
            return to
        write(data)
    return use


def hand_over(args: list[str]) -> None:
    """Called first by every start. Does not come back when a downloaded copy takes over."""
    if BASE != REPO_ROOT or {"--self-test", "--make-deb", "--make-release", "--make-public"} & set(args):       # those are about the code at hand
        return                                           # this already is the chosen copy
    server = not {"--checkup", "--window", "--make-app", "--help", "-h"} & set(args)
    use = choose(__version__, count=server, window="--window" in args)
    if use:
        argv = command(folder(use), *args)
        os.execve(argv[0], argv, {**os.environ, "CONTROL_PANEL_BASE": str(BASE)})


def window_works() -> None:
    """The same for Ubuntu's window: it is open and has a page in it."""
    data = read()
    if data.get("use") == __version__ != data.get("window"):
        write({**data, "window": __version__, "opens": 0})


def works() -> None:
    """The page says it has put its first screen up, so this copy is good. Older ones are no longer needed, apart from the one before it."""
    data = read()
    if data.get("use") != __version__ or data.get("works"):
        return
    write({**data, "works": True, "tries": 0})
    keep = {__version__, data.get("before")}
    for old in home().iterdir():
        if old.is_dir() and old.name not in keep:
            shutil.rmtree(old, ignore_errors=True)


def switch(version: str | None) -> dict[str, Any]:
    """Use this version from the next start. None is the one that came with the computer. Gives back what was in use."""
    before = read()
    known = {k: before[k] for k in ("bad",) if k in before}
    write({**known, "use": version, "works": version is None, "tries": 0, "before": __version__ if usable(__version__) else None})
    return before


def again(args: list[str]) -> None:
    """Start over in place, as whichever copy is chosen now. The process stays the same, so the window keeps its server."""
    launcher = system.launcher(BASE)
    os.environ["CONTROL_PANEL_AGAIN"] = "1"              # an option could be one that an older copy does not know
    os.chdir(BASE)
    os.execv(launcher[0], [*launcher, *args])
