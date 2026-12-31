"""How the panel's own programs find each other on this computer: the window, the browser page, the weekly check and the server.

The key in ~/.config (or Application Support) lets a program use the panel. It is only given to a program that first shows it has the
same key, because any other program can sit on the panel's port while the panel is closed. A browser gets an address that works once.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import subprocess
from typing import Any
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .paths import P, private_dir



class _Stay(HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **more: Any) -> None:
        return None


_web = build_opener(ProxyHandler({}), _Stay)             # never through a proxy, and never on to another address


def access_key() -> str:
    """Kept between launches, so a window that is open keeps working. Only this user can read it."""
    file = private_dir(P.state) / "key"
    try:
        key = file.read_text().strip()
        if len(key) >= 32:
            return key
    except OSError:
        pass
    key = secrets.token_urlsafe(32)
    with os.fdopen(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
        handle.write(key)
    return key


def proof(key: str, port: int, word: str) -> str:
    """Shows that somebody has the key without saying it. The port is in it, so an answer can't be passed on from a panel on another one."""
    return hmac.new(key.encode(), f"control-panel\n{port}\n{word}".encode(), hashlib.sha256).hexdigest()


def _has_port(pid: int, port: int) -> bool:
    """Whether it is this process that listens there. Only the system knows for sure."""
    try:
        if os.path.isdir("/proc/self/fd"):
            mine = {os.readlink(f.path) for f in os.scandir(f"/proc/{pid}/fd")}
            with open("/proc/net/tcp") as rows:
                return any(f"socket:[{w[9]}]" in mine for w in (line.split() for line in rows) if len(w) > 9 and w[3] == "0A" and w[1].endswith(f":{port:04X}"))
        return subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), f"-iTCP:{port}", "-sTCP:LISTEN", "-t"], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL).stdout.strip() == str(pid)
    except (OSError, subprocess.SubprocessError):
        return False


def who(port: int, child: int | None = None) -> str | None:
    """The version of our panel on this port. None when there is none, or when what answers can't show that it is ours.
    `child`: the server that the program asking this started itself. One from before 0.11.0 can't show it, and then the system has to say that it is the one that listens."""
    word = secrets.token_hex(16)
    try:
        with _web.open(f"http://127.0.0.1:{port}/api/ping?word={word}", timeout=3) as reply:
            said = json.loads(reply.read(10_000))
        if said.get("app") != "mac-control-panel":
            return None
        if hmac.compare_digest(str(said.get("proof") or ""), proof(access_key(), port, word)):
            return str(said["version"])
        return str(said["version"]) if "proof" not in said and child and _has_port(child, port) else None
    except (OSError, ValueError, KeyError, AttributeError):
        return None


def ask(port: int, route: str, body: dict[str, Any] | None = None, *, timeout: int = 30, child: int | None = None) -> Any:
    """One question to our own panel. Raises OSError when it is not there."""
    if not who(port, child):
        raise OSError("our panel is not there")
    request = Request(f"http://127.0.0.1:{port}/api/{route}", data=None if body is None else json.dumps(body).encode(), headers={"X-Panel-Key": access_key(), "Content-Type": "application/json"})
    with _web.open(request, timeout=timeout) as reply:
        return json.load(reply)


def address(port: int, word: str) -> str:
    return f"http://127.0.0.1:{port}/#open={quote(word, safe='')}"


def door(port: int, *, long: bool = False) -> str:
    """An address for a browser. Other programs can see which addresses are opened, so this one works once and only for a short time."""
    return address(port, ask(port, "door", {"long": long})["word"])
