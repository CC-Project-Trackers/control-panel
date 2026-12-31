"""Where things live. Tests point `P` at a throwaway home folder."""

from __future__ import annotations

from contextlib import contextmanager
import errno
import fcntl
import os
from pathlib import Path
import re
import secrets
import stat
import threading
from typing import Any, Iterator

from . import system

REPO_ROOT = Path(__file__).resolve().parent.parent                    # where this copy of the code is
BASE = Path(os.environ.pop("CONTROL_PANEL_BASE", "") or REPO_ROOT)      # where the copy is that came with the computer (see versions.py)
PACKAGED = BASE.parts[-3:] == ("Contents", "Resources", "panel") and BASE.parents[2].suffix == ".app"          # inside the Mac app that somebody downloaded, which holds everything it needs
SPARE = ".panel-tmp"                                     # how a file or folder ends that is still being made
SF_DATALESS = 0x40000000  # macOS: the file is only in iCloud; reading it would download it


class _Paths:
    def __init__(self) -> None:
        self.set_home(os.environ.get("CONTROL_PANEL_HOME") or Path.home())

    def set_home(self, home: str | Path) -> None:
        self.home = Path(home).resolve()
        self.real_home = self.home == Path.home().resolve()
        self.state = self.home / system.STATE
        self.backups = self.home / system.BACKUPS
        self.points = self.home / system.POINTS

    def expand(self, path: str | Path) -> Path:
        """`~/x` and relative paths are taken from the home folder; symlinks are kept."""
        text = str(path)
        if text == "~":
            return self.home
        if text.startswith("~/"):
            text = text[2:]
        return Path(os.path.normpath(self.home / text))

    def tilde(self, path: str | Path) -> str:
        text = str(path)
        home = str(self.home)
        return "~" + text[len(home):] if text == home or text.startswith(home + "/") else text

    def shorten(self, text: str) -> str:
        """The same for a sentence or command, leaving copies of the home path inside longer paths alone."""
        return re.sub(rf"(?<![\w./-]){re.escape(str(self.home))}(?=/|$|[^\w.-])", "~", text)


P = _Paths()


def app_bundle() -> Path:
    """The Mac app around the page: the one that was downloaded, or the one made from the project folder."""
    return BASE.parents[2] if PACKAGED else P.expand("Applications/Mac Control Panel.app")


def private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def spare(path: str | Path) -> Path:
    """A name next to `path` for something that is still being made. No two are the same, so two panels never work on one, and nothing that is there is in the way."""
    return Path(path).parent / f".{os.path.basename(path)[:180]}.{secrets.token_hex(4)}{SPARE}"


def write_private(file: Path, data: str | bytes) -> None:
    """Replace one of the panel's own files in one step. Only you can read it."""
    tmp = spare(file)
    try:
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as handle:
            handle.write(data.encode("utf-8", errors="surrogateescape") if isinstance(data, str) else data)
        os.replace(tmp, file)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def set_aside(file: Path) -> Path | None:
    """Keep a file of the panel that can't be read, under another name, so that writing it again never throws away what was in it."""
    if not file.exists():
        return None
    kept = file.with_name(f"{file.stem}.damaged-{secrets.token_hex(3)}{file.suffix}")
    os.replace(file, kept)
    return kept


class Busy(Exception):
    """Another panel is changing something right now."""


class NoLock(OSError):
    """Nobody can tell whether another panel is changing something."""

    def __init__(self, file: Path, why: str) -> None:
        super().__init__(f"Nothing was changed, because the panel can’t make sure that it is the only one: {P.tilde(file)} can’t be used ({why})")


def _hold(name: str, how: int) -> Any:
    """The open lock file, or None on a full disk or one that knows no locks. There a change goes on, or nobody could free any space."""
    file = private_dir(P.state) / name
    try:
        handle = os.fdopen(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "w")
    except OSError as error:
        if error.errno in (errno.ENOSPC, errno.EDQUOT):
            return None
        raise NoLock(file, error.strerror or type(error).__name__) from error
    try:
        fcntl.flock(handle, how)
        return handle
    except BaseException as error:
        handle.close()
        if isinstance(error, BlockingIOError):
            raise Busy from error
        if isinstance(error, OSError) and error.errno in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOLCK):
            return None
        raise


@contextmanager
def only_one(*, wait: bool) -> Iterator[None]:
    """Held by the panel that is changing something, also when its window was closed and it is only finishing. The system lets go of it when that program ends, however it ends."""
    handle = _hold("changing.lock", fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
    try:
        yield
    finally:
        if handle:
            handle.close()


class Shared:
    """One at a time for something every open panel reads and writes, such as the restore points. The same thread may go in again.
    `loose` is for what the panel can find out again, such as the last scan: that goes on when the lock file can't be used."""

    def __init__(self, name: str, *, loose: bool = False) -> None:
        self.name, self.loose, self._lock, self._depth, self._handle = name, loose, threading.RLock(), 0, None

    def __enter__(self) -> None:
        self._lock.acquire()
        try:
            if not self._depth:
                self._handle = _hold(f"{self.name}.lock", fcntl.LOCK_EX)
        except BaseException as error:
            if self.loose and isinstance(error, NoLock):
                self._depth = 1
                return
            self._lock.release()
            raise
        self._depth += 1

    def __exit__(self, *_: object) -> None:
        self._depth -= 1
        if not self._depth and self._handle:
            self._handle.close()
            self._handle = None
        self._lock.release()


def is_dataless(path: str | Path) -> bool:
    try:
        return bool(getattr(os.lstat(path), "st_flags", 0) & SF_DATALESS)
    except OSError:
        return False


def read_text(path: str | Path, limit: int | None = None) -> str | None:
    """Text of a regular file, or None if it is missing, unreadable or only in iCloud."""
    try:
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_flags", 0) & SF_DATALESS:
            return None
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read(limit) if limit else handle.read()
    except OSError:
        return None


def inside(path: str | Path, parent: str | Path) -> bool:
    path, parent = os.path.normpath(path), os.path.normpath(parent)
    return path == parent or path.startswith(parent + os.sep)
