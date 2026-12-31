"""Two computers of the same person, a Mac and an Ubuntu one, seeing each other's setup and copying it across.

How it is kept safe:
- They are paired once. One shows a code, the other types it, and the first one then has to allow it. The code works once, for ten
  minutes, and five wrong tries end it.
- Each has a certificate of its own. Pairing exchanges them, and from then on both only talk to exactly that one (TLS 1.3, checked
  on both sides). The code proves that nobody sits in between while they are exchanged.
- The waiting computer listens only while it is pairing or paired, only on addresses of a home network or Tailscale, and drops
  anyone else.
- The other computer can ask for a fixed list of things (see `Desk`). It can't change anything here unless that is switched on here.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import subprocess
from tempfile import TemporaryDirectory
import threading
import time
from typing import Any, Callable

from . import __version__, glance, keys, points, system, updates
from .apps import which
from .paths import P, Shared, private_dir, write_private
from .redact import VAULT

PORT = 4748
VALID, WRONG = 600, 5                                    # seconds a code works, and how many wrong tries end it
MAX_WORDS, MAX_DATA = 60_000_000, 600_000_000
TAILSCALE = ipaddress.ip_network("100.64.0.0/10")


class LinkError(Exception):
    """What went wrong, in plain words."""


# ------------------------------------------------------------------ addresses and codes
def is_private(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.version == 4 and (ip.is_loopback or ip in TAILSCALE or any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")))


def addresses() -> list[str]:
    """This computer's own addresses on a home network or Tailscale. Those of virtual networks, as Docker makes them, don't count."""
    if forced := os.environ.get("CONTROL_PANEL_ADDRESS"):                                 # only for trying it out
        return [forced]
    try:
        if system.LINUX:
            text = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, timeout=5).stdout
            rows = re.findall(r"^\d+: (\S+)\s+inet ([\d.]+)", text, re.M)
        else:
            text = subprocess.run(["/sbin/ifconfig"], capture_output=True, text=True, timeout=5).stdout
            rows = [(block.split(":")[0], ip) for block in re.split(r"\n(?=\S)", text) for ip in re.findall(r"^\s+inet ([\d.]+)", block, re.M)]
    except (OSError, subprocess.SubprocessError):
        return []
    found = [ip for name, ip in rows if is_private(ip) and not re.match(r"lo|docker|br-|veth|virbr|lxd|bridge|vmnet|cni|flannel", name) and not ip.startswith("169.254.")]
    return sorted(dict.fromkeys(found), key=lambda ip: ipaddress.ip_address(ip) in TAILSCALE)[:4]


def make_code(address: str, secret: bytes) -> str:
    """One code to type: it holds the address and 48 random bits."""
    text = base64.b32encode(ipaddress.ip_address(address).packed + secret).decode()
    return "-".join(text[n:n + 4] for n in range(0, 16, 4))


def read_code(text: str) -> tuple[str, bytes]:
    plain = re.sub(r"[\s-]", "", text.upper()).replace("0", "O").replace("1", "I").replace("8", "B")
    if not re.fullmatch(r"[A-Z2-7]{16}", plain):
        raise LinkError("A code has 16 letters and numbers. Look at it again")
    raw = base64.b32decode(plain)
    address = str(ipaddress.ip_address(raw[:4]))
    if not is_private(address):
        raise LinkError("That code is not right. Look at it again")
    return address, raw[4:]


def _proof(secret: bytes, who: str, *parts: bytes) -> str:
    key = hashlib.scrypt(secret, salt=b"control-panel pairing", n=2**15, r=8, p=1, maxmem=2**26, dklen=32)
    return hmac.new(key, b"\0".join([who.encode(), *(hashlib.sha256(p).digest() for p in parts)]), hashlib.sha256).hexdigest()


# ------------------------------------------------------------------ who we are, and who the other one is
def _folder() -> Path:
    private_dir(P.state)
    return private_dir(P.state / "link")


def identity() -> tuple[Path, Path]:
    """This computer's certificate and its private key, which never leaves it. Made at the first pairing."""
    cert, key = _folder() / "me.crt", _folder() / "me.key"
    if not (cert.exists() and key.exists()):
        program = "/usr/bin/openssl" if Path("/usr/bin/openssl").exists() else which("openssl")
        if not program:
            raise LinkError("The program openssl is missing. Install it first")
        with TemporaryDirectory(dir=_folder()) as tmp:
            done = subprocess.run([program, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256", "-days", "3650", "-subj", f"/CN=control-panel-{secrets.token_hex(8)}",
                                   "-keyout", f"{tmp}/key", "-out", f"{tmp}/crt"], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
            if done.returncode:
                raise LinkError("This computer could not make its certificate")
            os.chmod(f"{tmp}/key", 0o600)
            os.replace(f"{tmp}/key", key)
            os.replace(f"{tmp}/crt", cert)
    return cert, key


def peer() -> dict[str, Any] | None:
    try:
        data = json.loads((_folder() / "other.json").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and data.get("cert") else None
    except (OSError, ValueError):
        return None


def _keep(data: dict[str, Any] | None) -> None:
    file = _folder() / "other.json"
    if data is None:
        file.unlink(missing_ok=True)
        return
    write_private(file, json.dumps(data))


_peer = Shared("link")                                   # one change to that file at a time, also by a second panel, so none is lost


def peer_id(other: dict[str, Any]) -> str:
    """Names one connection. Connecting the same computer again makes another one."""
    return hashlib.sha256(f"{other['cert']}\n{other.get('since')}".encode()).hexdigest()[:16]


def _change(cert: str | None = None, **new: Any) -> None:
    """Change what is known about the other computer. `cert`: only when it is still that one."""
    with _peer:
        now = peer()
        if now and cert in (None, now["cert"]):
            _keep({**now, **new})


def _host() -> str:
    name = socket.gethostname().split(".")[0]
    return name if re.fullmatch(r"[A-Za-z0-9-]{1,63}", name) else ""


def _der(pem: str) -> bytes:
    return ssl.PEM_cert_to_DER_cert(pem)


def _context(serve: bool, other: str | None) -> ssl.SSLContext:
    """`other` is the one certificate that is accepted. Without it, while pairing, the code has to prove who it is."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if serve else ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED if other else ssl.CERT_NONE
    context.load_cert_chain(*identity())
    if other:
        context.load_verify_locations(cadata=other)
    return context


# ------------------------------------------------------------------ messages
def send(sock: ssl.SSLSocket, words: Any, data: bytes = b"") -> None:
    text = json.dumps(words, ensure_ascii=False).encode()
    sock.sendall(struct.pack(">IQ", len(text), len(data)) + text)
    if data:
        sock.sendall(data)


def _read(sock: ssl.SSLSocket, size: int) -> bytes:
    out = bytearray()
    while len(out) < size:
        part = sock.recv(min(1 << 20, size - len(out)))
        if not part:
            raise ConnectionError("closed")
        out += part
    return bytes(out)


def receive(sock: ssl.SSLSocket, limit: int = MAX_DATA) -> tuple[Any, bytes]:
    """`limit` 0 is for the short messages of a greeting, when nothing is known yet about who is talking."""
    words, data = struct.unpack(">IQ", _read(sock, 12))
    if words > (MAX_WORDS if limit else 20_000) or data > limit:
        raise ConnectionError("too big")
    return json.loads(_read(sock, words)), _read(sock, data)


# ------------------------------------------------------------------ what the other computer may ask for
class Desk:
    """Answers the paired computer. Everything it can ask for is in here."""

    def __init__(self, store: Any, planner: Any, runner: Any) -> None:
        self.store, self.planner, self.runner = store, planner, runner

    def answer(self, words: dict[str, Any], data: bytes) -> tuple[Any, bytes]:
        work: dict[str, Callable[[dict[str, Any], bytes], Any]] = {
            "ping": lambda w, d: {}, "look": self.look, "setup": self.setup, "take": self.take, "compare": self.compare, "plan": self.plan, "run": self.run, "job": self.job}
        name = str(words.get("ask"))
        if name not in work:
            return {"error": "The panels on the two computers have different versions. Update both"}, b""
        if name in ("plan", "run") and not (peer() or {}).get("mayChange"):
            return {"error": f"{self.store.machine['name']} does not allow changes from the other computer. Switch that on there"}, b""
        try:
            out = work[name](words, data)
        except (LinkError, points.PointError) as error:
            return {"error": str(error)}, b""
        except Exception as error:  # noqa: BLE001 - the other side gets a short reason, and this one keeps running
            from .actions import ActionError
            return {"error": VAULT.scrub(str(error)) if isinstance(error, ActionError) else f"Something went wrong there ({type(error).__name__})"}, b""
        words, data = out if isinstance(out, tuple) else (out, b"")
        return (words if name == "setup" else VAULT.scrub_data(words)), data

    def look(self, words: dict[str, Any], data: bytes) -> dict[str, Any]:
        return {"machine": self.store.machine, "version": __version__, "glance": glance.glance(self.store, busy=self.runner.quiet().locked()), "items": items(self.store), "mayChange": bool((peer() or {}).get("mayChange")), "mayKeys": bool((peer() or {}).get("mayKeys"))}

    def setup(self, words: dict[str, Any], data: bytes) -> tuple[dict[str, Any], bytes]:
        """The setup of this computer. Its keys only when that is switched on here, and never without a line in Activity."""
        other = peer() or {}
        if words.get("keys") and not other.get("mayKeys"):
            raise LinkError(f"{self.store.machine['name']} does not hand out its keys to the other computer. Switch that on there, under Other computer, or copy without the keys")
        with self.runner.alone():                            # halfway through a change it would hold something that never was
            found, out = pack(self.store, bool(words.get("keys")))
        if found["keys"]:
            self.planner.activity.note(f"Keys copied to {other.get('name') or 'the other computer'}", [f"{len(found['keys'])} key{'s' if len(found['keys']) != 1 else ''} of your setup went there over the encrypted connection, because it asked for them"])
        return found, out

    def take(self, words: dict[str, Any], data: bytes) -> dict[str, Any]:
        return {"point": unpack(data, words.get("keys") or {})}

    def compare(self, words: dict[str, Any], data: bytes) -> dict[str, Any]:
        return difference(str(words.get("point")), self.store)

    def plan(self, words: dict[str, Any], data: bytes) -> dict[str, Any]:
        """Only putting back a setup, with the same steps this computer would show itself."""
        made = self.planner.make({"action": "restore", "point": words.get("point"), "rows": words.get("rows"), "keys": words.get("keys")})
        self.runner.remember(made)
        return made.public()

    def run(self, words: dict[str, Any], data: bytes) -> dict[str, Any]:
        return {"job": self.runner.start(str(words.get("plan")), words.get("typed"))}

    def job(self, words: dict[str, Any], data: bytes) -> dict[str, Any]:
        job = self.runner.jobs.get(str(words.get("job")))
        if not job:
            raise LinkError("That is no longer running")
        return {k: job.get(k) for k in ("status", "log", "problems", "result", "after")} | {"did": bool(job.get("did") or job.get("canUndo"))}


def _alike(server: dict[str, Any]) -> str:
    """The same for a server that is set up the same way on both computers, apart from where its program is. Keys are not in what this gets."""
    told = {**server, "command": os.path.basename(str(server.get("command") or ""))}
    return hashlib.sha256(P.shorten(json.dumps(told, sort_keys=True, default=str)).encode()).hexdigest()[:16]


_contents: dict[tuple[str, Any, Any], str] = {}


def _content(p: dict[str, Any]) -> str:
    """By everything in a skill. The scan only looks inside the files when there is a second copy on the same computer."""
    folder = os.path.realpath(P.expand(p["path"]))
    try:
        stamp = max((os.lstat(os.path.join(at, n)).st_mtime_ns for at, folders, names in os.walk(folder) for n in ("", *names)), default=0)
    except OSError:
        stamp = time.time_ns()
    key = (folder, p.get("hash"), stamp)
    if key not in _contents:
        try:
            _contents[key] = updates.tree_hash(folder)
        except OSError:                                    # moved, or not for this account to read: never the same as what is there
            return "unread " + os.urandom(8).hex()
    return _contents[key]


def items(store: Any) -> list[dict[str, Any]]:
    """What the two computers are compared by: whole-computer things, not what a plugin or another package brought along."""
    out = []
    for item in store.public()["items"]:
        places = [p for p in item["placements"] if p["scope"] == "user"]
        folders = {p["id"]: P.shorten((store.find(p["id"]) or {}).get("cwd") or "") for p in places if p.get("mcp")}          # where it starts says which program it is
        if places and not item.get("bundle") and item["kind"] != "connector" and item.get("on_request", True) is not False:
            out.append({"kind": item["kind"], "name": item["name"], "manager": item.get("manager"), "version": next((p["version"] for p in places if p.get("version")), None), "hash": sorted({_content(p) if item["kind"] == "skill" else p.get("hash") or _alike({**p["mcp"], "cwd": folders[p["id"]]}) for p in places if p.get("hash") or p.get("mcp")}), "desc": (item.get("desc") or "")[:160]})
    return out


def difference(point_id: str, store: Any) -> dict[str, Any]:
    """What a setup would change on this computer, for the page."""
    point = points.read(point_id)
    every = points.compare(point, store)
    rows = [{"key": r["key"], "state": r["state"], "note": r["note"], "lock": r["lock"], "keys": points.missing_keys([r["item"]], point, points.ticked(every, set())) if r["state"] != "added" and not r["lock"] else {},
             **{k: r["item"].get(k) for k in ("type", "name", "path", "project", "app", "manager", "version")}} for r in every]
    return {"name": point["name"], "time": point["time"], "machine": point["machine"], "rows": rows}


def pack(store: Any, with_keys: bool) -> tuple[dict[str, Any], bytes]:
    """This computer's setup as it is now. Its keys only go along when asked for, and only inside the encrypted connection."""
    point = points.save(store, f"{store.machine['name']}, {time.strftime('%B')} {time.localtime().tm_mday}")
    try:
        with TemporaryDirectory(dir=_folder()) as tmp:
            data = points.export(point["id"], Path(tmp)).read_bytes()
        found = {k: value for k in point["keys"] if (value := keys.KEYS.get(k))} if with_keys else {}
    finally:
        points.delete(point["id"])                       # it was only made to be sent
    return {"keys": found, "missed": point.get("missed") or []}, data


def unpack(data: bytes, found: dict[str, Any]) -> str:
    """Put a received setup with the restore points. Nothing is changed by that. Keys go straight into the password store."""
    with TemporaryDirectory(dir=_folder()) as tmp:
        file = Path(tmp) / "received.macsetup"
        file.write_bytes(data)
        point = points.bring_in(file)
    for key_id, value in found.items():
        if key_id in point["keys"] and isinstance(value, str) and keys.KEYS.put(value, key_id, new=True):          # one that is here already is never replaced from outside
            VAULT.learn(point["keys"][key_id]["name"], value, always=True)
    return str(point["id"])


# ------------------------------------------------------------------ the connection
class Link:
    """Either waits for the other computer or calls it. Whoever calls also keeps one line open the other way, so both can ask."""

    def __init__(self, desk: Desk) -> None:
        self.desk = desk
        self.lock = threading.RLock()
        self.sockets: dict[str, socket.socket] = {}
        self.back: ssl.SSLSocket | None = None               # the line on which the waiting computer asks the calling one
        self.back_of: str | None = None                      # the certificate of who that is
        self.cancelled: set[str] = set()                     # attempts to connect that were ended, also when that came first
        self.back_lock = threading.Lock()
        self.offer: dict[str, Any] | None = None             # a code that is being shown
        self.joining: dict[str, Any] | None = None           # a code that was typed here, while the other side has not answered
        self.seen = 0.0
        self.problem: str | None = None
        self.stopped = False
        self.wake = threading.Event()

    def start(self) -> None:
        threading.Thread(target=self._tend, daemon=True).start()

    # ---- state for the page
    def public(self) -> dict[str, Any]:
        other, offer = peer(), self.offer
        return {"paired": {"id": peer_id(other)} | {k: other.get(k) for k in ("name", "os", "role", "address", "mayChange", "mayKeys", "since")} if other else None, "online": bool(other) and time.time() - self.seen < 50, "seen": self.seen or None, "problem": self.problem,
                "offer": {"codes": offer["codes"], "until": offer["until"], "asked": None if offer["ended"] else offer["asked"] and {k: offer["asked"][k] for k in ("name", "os", "request")}, "ended": offer["ended"]} if offer else None}

    def stop(self) -> None:
        self.stopped = True
        self.wake.set()
        self._close()

    def _close(self) -> None:
        with self.lock:
            for sock in self.sockets.values():
                sock.close()
            self.sockets.clear()
            if self.back:
                self.back.close()
                self.back = None

    # ---- pairing: the computer that shows the code
    def wait(self) -> None:
        if peer():
            raise LinkError("This computer is already connected to another one")
        places = addresses()
        if not places:
            raise LinkError("This computer is not on a network right now")
        secret = secrets.token_bytes(6)
        identity()
        with self.lock:
            self.offer = {"secret": secret, "codes": [{"code": make_code(ip, secret), "tailscale": ipaddress.ip_address(ip) in TAILSCALE, "address": ip} for ip in places], "until": time.time() + VALID, "wrong": 0, "asked": None, "answer": None, "ended": None, "event": threading.Event()}
        self.wake.set()

    def is_still(self, wanted: Any) -> dict[str, Any]:
        """The connected computer, when it is the one the page was showing."""
        other = peer()
        if not other:
            raise LinkError("No other computer is connected")
        if wanted and wanted != peer_id(other):
            raise LinkError("Another computer is connected now than the one this page was showing, so nothing was done. Open the page again")
        return other

    def cancel(self, attempt: str | None = None) -> None:
        with self.lock:
            if attempt:
                self.cancelled.add(attempt)
            offer, self.offer = self.offer, None
            if self.joining:
                self.joining["stopped"] = True
                if self.joining["sock"]:
                    try:
                        self.joining["sock"].shutdown(socket.SHUT_RDWR)          # it is waiting for an answer, and this ends the wait
                    except OSError:
                        pass
        if offer:
            offer["answer"] = False
            offer["event"].set()
        self.wake.set()

    def allow(self, yes: bool, may_change: bool, may_keys: bool = False, request: str | None = None) -> None:
        """`request` is the one the person saw, so that an answer never goes to a later one."""
        offer = self.offer
        if not offer or not offer["asked"] or offer["ended"] or request is not None and request != offer["asked"]["request"]:
            raise LinkError("That computer is not asking to connect any more")
        offer["answer"], offer["mayChange"], offer["mayKeys"] = yes, may_change, may_keys
        offer["event"].set()
        for _ in range(50):                                  # until the other side has been told
            if self.offer is not offer:
                return
            time.sleep(.1)

    def _pair(self, sock: ssl.SSLSocket) -> None:
        offer = self.offer
        words, _ = receive(sock, 0)
        if not offer or offer["ended"] or time.time() > offer["until"] or offer["asked"] or words.get("ask") != "pair":
            return send(sock, {"error": "That computer is not showing a code any more. Start again there"})
        mine, theirs = _der(identity()[0].read_text()), _der(str(words["cert"]))
        nonce = bytes.fromhex(str(words["nonce"]))
        if not hmac.compare_digest(_proof(offer["secret"], "caller", mine, theirs, nonce), str(words["proof"])):
            offer["wrong"] += 1
            if offer["wrong"] >= WRONG:
                offer["ended"] = "Someone typed a wrong code five times, so this code no longer works"
            return send(sock, {"error": "The code is not right. Look at it again"})
        with self.lock:
            if offer["asked"]:                               # two at the same moment: the first one goes on
                return send(sock, {"error": "That computer is not showing a code any more. Start again there"})
            offer["asked"] = {"name": str(words.get("name"))[:80], "os": str(words.get("os"))[:80], "request": secrets.token_hex(8)}
        offer["until"] = time.time() + VALID
        done = False
        try:
            send(sock, {"proof": _proof(offer["secret"], "waiter", mine, theirs, nonce), "name": self.desk.store.machine["name"], "os": self.desk.store.machine["os"], "host": _host()})
            offer["event"].wait(VALID)
            yes = offer["answer"] is True and self.offer is offer
            send(sock, {"yes": yes})
            if yes:
                receive(sock, 0)                             # the other side has written it down too
                with self.lock:
                    if self.offer is offer and not self.stopped:
                        with _peer:
                            _keep({"name": offer["asked"]["name"], "os": offer["asked"]["os"], "cert": ssl.DER_cert_to_PEM_cert(theirs), "role": "wait", "mayChange": bool(offer.get("mayChange")), "mayKeys": bool(offer.get("mayKeys")), "since": time.time()})
            done = True
        finally:
            with self.lock:
                if self.offer is offer:
                    if done and offer["answer"] is not None:
                        self.offer = None
                    else:                                    # or the page would go on asking about a computer that is gone
                        offer["ended"] = f"{offer['asked']['name']} went away before it was finished, so nothing was connected" if not done else "Nobody answered in time, so nothing was connected"
            self.wake.set()

    # ---- pairing: the computer where the code is typed
    def join(self, text: str, may_change: bool, may_keys: bool = False, name: str | None = None) -> dict[str, Any]:
        """`name` is what the page calls this attempt, to be able to cancel it."""
        if peer():
            raise LinkError("This computer is already connected to another one")
        address, secret = read_code(text)
        with self.lock:
            if self.joining:
                raise LinkError("This computer is connecting already")
            if name in self.cancelled:
                raise LinkError("You cancelled it, so nothing was connected")
            attempt = self.joining = {"stopped": False, "sock": None}
        try:
            return self._join(address, secret, attempt, may_change, may_keys)
        except (OSError, ValueError, struct.error) as error:
            raise LinkError("The connection was lost before it was finished, so nothing was connected" if not attempt["stopped"] else "You cancelled it, so nothing was connected") from error
        finally:
            self.joining = None

    def _join(self, address: str, secret: bytes, attempt: dict[str, Any], may_change: bool, may_keys: bool) -> dict[str, Any]:
        mine = identity()[0].read_text()
        with self._dial(address, None) as sock:
            with self.lock:
                attempt["sock"] = sock
                if attempt["stopped"]:
                    raise ConnectionError("cancelled")
            theirs, nonce = sock.getpeercert(binary_form=True) or b"", secrets.token_bytes(16)
            send(sock, {"ask": "pair", "cert": mine, "nonce": nonce.hex(), "proof": _proof(secret, "caller", theirs, _der(mine), nonce), "name": self.desk.store.machine["name"], "os": self.desk.store.machine["os"]})
            words, _ = receive(sock, 0)
            if words.get("error"):
                raise LinkError(str(words["error"]))
            if not hmac.compare_digest(_proof(secret, "waiter", theirs, _der(mine), nonce), str(words.get("proof"))):
                raise LinkError("The other computer could not prove that it knows the code, so nothing was connected")
            other = {"name": str(words.get("name"))[:80], "os": str(words.get("os"))[:80], "cert": ssl.DER_cert_to_PEM_cert(theirs), "role": "call", "address": address, "host": str(words.get("host"))[:80], "mayChange": may_change, "mayKeys": may_keys, "since": time.time()}
            sock.settimeout(VALID + 10)
            answer, _ = receive(sock, 0)
            if not answer.get("yes"):
                raise LinkError(f"{other['name']} did not allow it")
            with self.lock:                                  # a Cancel comes either before this, or finds a finished connection
                if attempt["stopped"]:
                    raise ConnectionError("cancelled")
                with _peer:
                    _keep(other)
            try:
                send(sock, {"done": True})
            except OSError:
                self.forget()                                # the other side does not have it, so neither should this one
                raise
        self.wake.set()
        return other

    def forget(self) -> None:
        with _peer:
            _keep(None)
        self.seen, self.problem = 0.0, None
        self._close()
        self.wake.set()

    def permit(self, may_change: bool | None = None, may_keys: bool | None = None) -> None:
        _change(**{k: v for k, v in (("mayChange", may_change), ("mayKeys", may_keys)) if v is not None})

    # ---- asking
    def _call(self, other: dict[str, Any]) -> ssl.SSLSocket:
        """Its address can change when it joins the network again. Then it is looked up by name."""
        try:
            return self._dial(other["address"], other["cert"])
        except LinkError:
            try:
                now = socket.gethostbyname(str(other.get("host")) + ".local") if other.get("host") else ""
            except OSError:
                now = ""
            if not is_private(now) or now == other["address"]:
                raise
            sock = self._dial(now, other["cert"])
            _change(other["cert"], address=now)
            return sock

    def _dial(self, address: str, cert: str | None, timeout: float = 8) -> ssl.SSLSocket:
        try:
            raw = socket.create_connection((address, PORT), timeout=timeout)
        except OSError as error:
            blocked = not system.LINUX and getattr(error, "errno", None) == 65        # what macOS says when the app may not use the local network
            raise LinkError(f"The other computer does not answer at {address}. " + ("macOS may be blocking it: allow Mac Control Panel in System Settings, Privacy & Security, Local Network. " if blocked else "")
                            + f"Check that its panel is open, that both are on the same network, and that no firewall there blocks port {PORT}") from error
        try:
            sock = _context(False, cert).wrap_socket(raw)
            if cert and sock.getpeercert(binary_form=True) != _der(cert):
                raise ssl.SSLError("another certificate")
            sock.settimeout(180)
            return sock
        except (OSError, ssl.SSLError) as error:
            raw.close()
            raise LinkError(f"The computer at {address} is not the one you connected, so nothing was sent" if cert else "The other computer did not answer properly. Start again there") from error

    def ask(self, name: str, data: bytes = b"", *, peer_id: Any = None, **words: Any) -> tuple[Any, bytes]:
        """Ask the other computer something. Raises LinkError with the reason when that is not possible. `peer_id`: only when it is still that one."""
        other = self.is_still(peer_id)
        try:
            if other["role"] == "call":
                with self._call(other) as sock:
                    send(sock, {"line": "ask"})
                    send(sock, {"ask": name, **words}, data)
                    reply, body = receive(sock)
            else:
                with self.back_lock:
                    if not self.back or self.back_of != other["cert"]:
                        raise LinkError(f"{other['name']} is not there right now. Open the panel on it")
                    try:
                        send(self.back, {"ask": name, **words}, data)
                        reply, body = receive(self.back)
                    except (OSError, ValueError, struct.error):
                        self.back.close()
                        self.back = None
                        raise
        except (OSError, ValueError, struct.error) as error:
            raise LinkError(f"The connection to {other['name']} was lost. Try again") from error
        self.seen, self.problem = time.time(), None
        if isinstance(reply, dict) and reply.get("error"):
            raise LinkError(str(reply["error"]))
        return reply, body

    # ---- keeping it going
    def _tend(self) -> None:
        """One thread: listens when this computer waits, keeps the line back open when it calls."""
        while not self.stopped:
            other, offer = peer(), self.offer
            if offer and time.time() > offer["until"] and not offer["ended"]:
                offer["ended"] = "The code has run out"
            try:
                if offer and not offer["ended"] or other and other["role"] == "wait":
                    self._listen()
                    if other and self.back and time.time() - self.seen > 20:
                        self.ask("ping")
                else:
                    with self.lock:
                        for sock in self.sockets.values():
                            sock.close()
                        self.sockets.clear()
                    if other and other["role"] == "call":
                        self._serve_back(other)              # stays here while the line is open
                        self.wake.wait(5)
                        self.wake.clear()
                        continue
            except LinkError as error:
                self.problem = str(error)
            except (OSError, ValueError):
                pass
            self.wake.wait(3 if offer else 10)
            self.wake.clear()

    def _listen(self) -> None:
        wanted = addresses()
        with self.lock:
            for ip in [ip for ip in self.sockets if ip not in wanted]:
                self.sockets.pop(ip).close()
            for ip in wanted:
                if ip not in self.sockets:
                    try:
                        sock = socket.create_server((ip, PORT), backlog=8)
                    except OSError:
                        self.problem = f"Another program uses port {PORT}"
                        continue
                    self.sockets[ip] = sock
                    threading.Thread(target=self._accept, args=(sock,), daemon=True).start()

    def _accept(self, sock: socket.socket) -> None:
        while True:
            try:
                raw, (address, _) = sock.accept()
            except OSError:
                return                                       # closed
            if not is_private(address) or threading.active_count() > 80:
                raw.close()
                continue
            threading.Thread(target=self._greet, args=(raw,), daemon=True).start()

    @staticmethod
    def _still(other: dict[str, Any]) -> bool:
        """Whether that computer is still the connected one. Someone can press Disconnect while a line is open."""
        return (peer() or {}).get("cert") == other["cert"]

    def _greet(self, raw: socket.socket) -> None:
        other = peer()
        raw.settimeout(10)
        try:
            sock = _context(True, other["cert"] if other else None).wrap_socket(raw, server_side=True)
        except (OSError, ssl.SSLError, LinkError):
            raw.close()
            return
        kept = False
        try:
            if not other:
                if self.offer:
                    self._pair(sock)
                return
            if sock.getpeercert(binary_form=True) != _der(other["cert"]):
                return
            words, _ = receive(sock, 0)
            sock.settimeout(180)
            if words.get("line") == "back":
                with self.back_lock:
                    if not self._still(other):               # disconnected while this line was being opened
                        return
                    if self.back:
                        self.back.close()
                    self.back_of = other["cert"]
                    self.back, kept, self.seen, self.problem = sock, True, time.time(), None
                return
            self.seen = time.time()
            words, data = receive(sock)
            if self._still(other):
                send(sock, *self.desk.answer(words, data))
        except (OSError, ValueError, KeyError, TypeError, struct.error):
            return
        finally:
            if not kept:
                sock.close()

    def _serve_back(self, other: dict[str, Any]) -> None:
        with self._call(other) as sock:
            send(sock, {"line": "back"})
            with self.lock:
                self.back = sock
            self.seen, self.problem = time.time(), None
            try:
                while not self.stopped and peer():
                    sock.settimeout(60)                      # the other side says something at least every 30 seconds
                    words, data = receive(sock)
                    if not self._still(other):
                        return
                    sock.settimeout(180)
                    self.seen = time.time()
                    send(sock, *self.desk.answer(words, data))
            except (OSError, ValueError, struct.error):
                return
            finally:
                with self.lock:
                    self.back = None
