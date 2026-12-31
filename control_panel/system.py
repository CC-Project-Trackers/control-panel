"""The few things that differ between a Mac and Ubuntu. Everything else in the panel is the same program."""

from __future__ import annotations

import ctypes
import functools
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys

LINUX = sys.platform.startswith("linux")

# Words for the page and the messages.
COMPUTER = "computer" if LINUX else "Mac"
OS = "Ubuntu" if LINUX else "macOS"
NAME = "Control Panel" if LINUX else "Mac Control Panel"
KEYSTORE = "password store" if LINUX else "Keychain"
# The folder the panel came in can hold somebody's own inventory of this Mac, with their rules. Those count then. Everybody else has the panel's own.
PERSONAL = not LINUX and (Path(os.environ.get("CONTROL_PANEL_BASE") or Path(__file__).resolve().parent.parent) / "inventory/policies.json").is_file()
RULES = "your Mac rules" if PERSONAL else "the panel’s rules"
RULES_FILE = "inventory/policies.json" if PERSONAL else "~/.config/control-panel/rules.json"

SUPPORT = ".config" if LINUX else "Library/Application Support"      # where apps keep their settings, from the home folder
BREW = "/home/linuxbrew/.linuxbrew" if LINUX else "/usr/local" if not os.path.exists("/opt/homebrew/bin/brew") and os.path.exists("/usr/local/bin/brew") else "/opt/homebrew"          # the second is where it is on a Mac with an Intel processor
STATE = ".local/state/control-panel" if LINUX else ".local/state/mac-control-panel"
BACKUPS = ".local/state/control-panel/backups" if LINUX else ".local/state/update_mac-backups/control-panel"
POINTS = ".local/state/control-panel/restore-points" if LINUX else ".local/state/update_mac-backups/restore-points"
BIN = (f"{BREW}/bin", "/usr/local/bin", *(("/snap/bin",) if LINUX else ()))
INSTALLED = Path("/usr/share/control-panel")                         # where the Ubuntu package puts the program


def born(info: os.stat_result) -> float:
    """When a file was made. Linux does not say, so there it is when it last changed."""
    return getattr(info, "st_birthtime", None) or info.st_mtime


def birth(path: str | Path) -> int | None:
    """On Linux, the moment a file or folder itself was made. A number of a file is given out again there as soon as it is free, so only both together say that it is
    the same one. A Mac never gives out a number twice."""
    if not LINUX:
        return None
    try:
        out = ctypes.create_string_buffer(256)
        if ctypes.CDLL(None, use_errno=True).statx(-100, os.fsencode(path), 0x100, 0x800, out) or not int.from_bytes(out.raw[:4], sys.byteorder) & 0x800:          # AT_FDCWD, AT_SYMLINK_NOFOLLOW, STATX_BTIME
            return None
        seconds, nanos = struct.unpack_from("=qI", out.raw, 80)          # stx_btime
        return seconds * 10**9 + nanos
    except (OSError, AttributeError, struct.error):
        return None


def machine() -> tuple[str, str]:
    """The computer's name, and its system with version."""
    if LINUX:
        name = ""
        try:
            name = next((line.partition("=")[2].strip().strip('"') for line in Path("/etc/machine-info").read_text().splitlines() if line.startswith("PRETTY_HOSTNAME=")), "")
        except OSError:
            pass
        return name or platform.node().split(".")[0], release().get("PRETTY_NAME") or "Linux"
    try:
        name = subprocess.run(["/usr/sbin/scutil", "--get", "ComputerName"], capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        name = ""
    return name or platform.node().split(".")[0], f"macOS {platform.mac_ver()[0]}"


@functools.cache
def release() -> dict[str, str]:
    try:
        return platform.freedesktop_os_release()
    except OSError:
        return {}


def launcher(base: Path) -> list[str]:
    """The command that starts this program again, from the folder it came in."""
    if base == INSTALLED:
        return ["/usr/bin/control-panel"]
    script = base / "control_panel/Open Control Panel.command"             # on a Mac it finds a Python that is new enough
    return [str(script)] if not LINUX and os.access(script, os.X_OK) else [sys.executable, "-m", "control_panel"]


# ------------------------------------------------------------------ opening things for the person
def start(*argv: str) -> bool:
    """Start something on the desktop and leave it running."""
    try:
        subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        return True
    except OSError:
        return False


def open_address(address: str) -> None:
    """A web page, a store page or an app, in whatever the person uses for it."""
    if LINUX:
        start("xdg-open", address)
    else:
        subprocess.run(["/usr/bin/open", address], check=False, timeout=30, stdin=subprocess.DEVNULL)


def reveal(path: str) -> None:
    """Show a file in the file manager."""
    if not LINUX:
        subprocess.run(["/usr/bin/open", "-R", path], timeout=10, check=False, stdin=subprocess.DEVNULL)
        return
    address = Path(path).absolute().as_uri()
    try:
        done = subprocess.run(["gdbus", "call", "--session", "--dest", "org.freedesktop.FileManager1", "--object-path", "/org/freedesktop/FileManager1", "--method",
                               "org.freedesktop.FileManager1.ShowItems", f"['{address}']", ""], capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
        if done.returncode == 0:
            return
    except (OSError, subprocess.SubprocessError):
        pass
    start("xdg-open", path if os.path.isdir(path) else os.path.dirname(path))


# ------------------------------------------------------------------ Linux only
def login_path() -> list[str]:
    """The folders a new Terminal window looks in. An app opened from its icon does not get these by itself."""
    shell = os.environ.get("SHELL") or "/bin/bash"
    if os.path.basename(shell) not in ("bash", "zsh") or not os.path.exists(shell):
        shell = "/bin/bash"
    try:
        done = subprocess.run([shell, "-lic", 'printf "@@%s@@" "$PATH"'], capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL, start_new_session=True)
    except (OSError, subprocess.SubprocessError):
        return []
    match = re.search(r"@@(.*?)@@", done.stdout)
    return [f for f in match.group(1).split(":") if f.startswith("/")] if match else []


def use_login_path() -> None:
    have = [f for f in os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin").split(":") if f]
    os.environ["PATH"] = ":".join(dict.fromkeys([*login_path(), *have]))


def notify(title: str, text: str) -> str:
    """A desktop notification. Clicking it brings the panel forward, because it carries the panel's name."""
    try:
        done = subprocess.run(["notify-send", "--app-name", NAME, "--icon", "control-panel", "--hint", "string:desktop-entry:control-panel", title, text], capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return "failed"
    return "sent" if done.returncode == 0 else "failed"


def user_service(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["systemctl", "--user", *args], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)


def has(command: str) -> bool:
    return shutil.which(command) is not None


def programs_running() -> dict[int, str]:
    """{process: the program file it runs}, for the processes this person can see."""
    out: dict[int, str] = {}
    for entry in os.scandir("/proc") if LINUX else ():
        if entry.name.isdigit():
            try:
                out[int(entry.name)] = os.readlink(f"/proc/{entry.name}/exe").removesuffix(" (deleted)")
            except OSError:
                continue
    return out
