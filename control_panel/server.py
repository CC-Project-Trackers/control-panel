"""The local web server. It answers only this Mac, only its own page, and only with the private key from the launcher."""

from __future__ import annotations

import gzip
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import threading
import time
from typing import Any
from urllib.parse import parse_qs, parse_qsl, urlsplit

from . import __version__, ask, checkup, cleanup, compare, glance, guard, link, local, points, project_update, repair, selfupdate, system, versions
from .actions import ActionError, Activity, Planner, Runner, lookup
from .guard import CATALOG
from .paths import P, read_text, write_private
from .redact import VAULT, hide
from .snapshot import Store

STATIC = Path(__file__).with_name("static")
FILES = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/style.css": ("style.css", "text/css; charset=utf-8"), "/icon.svg": ("icon.svg", "image/svg+xml")}
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
                               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin", "Cross-Origin-Opener-Policy": "same-origin",
}
MAX_BODY = 1_000_000


def _other(work: Any) -> Any:
    try:
        return work()
    except (link.LinkError, points.PointError) as error:
        raise ActionError(str(error)) from error


def _point(work: Any) -> Any:
    try:
        return work()
    except points.PointError as error:
        raise ActionError(str(error)) from error


def _downloads() -> Path:
    """Where a saved setup goes: Downloads, or the home folder when there is none."""
    folder = P.expand("Downloads")
    return folder if folder.is_dir() and os.access(folder, os.W_OK) else P.home


def _icon_off() -> bool:
    try:
        return json.loads((P.state / "window.json").read_text())["icon"] is False
    except (OSError, ValueError, KeyError):
        return False


def _rules() -> dict[str, Any]:
    """What the page has to know about the rules: how a lock because of a protected name starts, the folders to name, and whether there is an inventory to look in."""
    try:
        kept, older, projects = [guard.kept(str(guard.protected(w))) for w in guard.words()], list(guard.folders("older_folders")), list(guard.folders("project_folders"))
    except (OSError, ValueError):                            # the scan says so on the page
        kept, older, projects = [], [], []
    return {"kept": kept, "older": older, "projects": projects, "inventory": system.LINUX or CATALOG.is_dir()}


class Library:
    """Search over the full inventory catalogs (read-only)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stamp: float = -1
        self._rows: list[tuple[str, dict[str, Any]]] = []
        self._domains: list[dict[str, Any]] = []

    def _load(self) -> None:
        files, whole = sorted(CATALOG.glob("*.json")), True
        stamp = tuple((f.name, (info := f.stat()).st_mtime_ns, info.st_size) for f in files)          # of each one, because one can go away or be put back
        with self._lock:
            if stamp == self._stamp:
                return
            rows, domains = [], []
            for file in files:
                try:
                    data = json.loads(file.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    whole = False                         # looked at again the next time
                    domains.append({"id": file.stem, "title": f"{file.stem} (can’t be read)", "count": 0, "synced": None})
                    continue
                active = [i for i in data.get("items", []) if i.get("status") == "active"]
                domains.append({"id": data.get("domain", file.stem), "title": data.get("title", file.stem), "count": len(active), "synced": data.get("generated_at")})
                for item in active:
                    row = {k: item.get(k) for k in ("id", "name", "category", "source", "version", "path", "update_policy", "notes")} | {"domain": file.stem}
                    rows.append((" ".join(str(row[k] or "") for k in ("id", "name", "category", "source", "path", "notes")).lower(), row))
            self._rows, self._domains, self._stamp = rows, domains, stamp if whole else -1

    def search(self, text: str, domain: str, offset: int) -> dict[str, Any]:
        self._load()
        words = text.lower().split()
        hits = [row for blob, row in self._rows if (not domain or row["domain"] == domain) and all(w in blob for w in words)]
        return {"total": len(hits), "rows": hits[offset:offset + 100], "domains": self._domains}


def _library() -> Any:
    if system.LINUX:
        from . import linuxapps
        return linuxapps.Library()
    return Library()


class Panel:
    def __init__(self, port: int) -> None:
        self.key, self.asked = local.access_key(), time.monotonic()
        self.doors: dict[str, float] = {}                    # words that each let one browser page in, and until when
        self.store, self.activity, self.library = Store(), Activity(), _library()
        self.planner = Planner(self.store, self.activity)
        self.runner = Runner(self.store, self.activity)
        self.testing = threading.Semaphore(4)
        self.checking = threading.Lock()
        self.sign_in, self.again = selfupdate.SignIn(), False
        self.link = link.Link(link.Desk(self.store, self.planner, self.runner))
        panel = self

        class Handler(_Handler):
            pass

        Handler.panel = panel
        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_port
        self.hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}

    def check(self) -> bool:
        """The check-up, on its own thread. False when one is already going."""
        if not self.checking.acquire(blocking=False):
            return False

        def work() -> None:
            try:
                checkup.run(self.store, self.planner.test)
            finally:
                self.checking.release()
                self.store.version += 1
        threading.Thread(target=work, daemon=True).start()
        self.store.version += 1
        return True

    def look_for_updates(self, force: bool = False) -> None:
        """Is there a newer version of the panel itself? Asked in the background, about once a day."""
        def work() -> None:
            before = selfupdate.last()
            if selfupdate.look(force) != before:
                self.store.version += 1
        threading.Thread(target=work, daemon=True).start()

    def look_again(self) -> None:
        """While the menu bar icon is there, the panel can be open for days. Scan every few hours and look up updates once a day, so the icon is right."""
        if self.store.scanning or self.runner.quiet().locked() or self.checking.locked():
            return
        now, times = time.time(), self.store.times
        if now - times.get("ai", 0) > 6 * 3600:
            self.store.refresh_soon("walk", "tools")
        elif times.get("updates") and now - times["updates"] > 24 * 3600:     # only once the person has asked for updates here before
            self.store.refresh_soon("updates")
            self.look_for_updates()

    def door(self, seconds: int = 60) -> str:
        """An address that lets one page in, once."""
        now, word = time.time(), secrets.token_urlsafe(24)
        self.doors = {w: until for w, until in self.doors.items() if until > now} | {word: now + seconds}
        return word

    def enter(self, word: str) -> str:
        if self.doors.pop(word, 0) < time.time():
            raise ActionError("This address was used already, or is too old. Open the panel with its launcher")
        return self.key

    def restart(self) -> None:
        self.again = True
        threading.Timer(.3, self.server.shutdown).start()        # after this answer has gone out

    def url(self, seconds: int = 60) -> str:
        return local.address(self.port, self.door(seconds))


class _Handler(BaseHTTPRequestHandler):
    panel: Panel
    protocol_version = "HTTP/1.1"
    server_version = "MacControlPanel"
    sys_version = ""
    timeout = 60

    def log_message(self, *args: Any) -> None:
        pass

    # -------------------------------------------------------- replies
    def _send(self, code: int, body: bytes, kind: str) -> None:
        squeeze = len(body) > 2000 and "gzip" in self.headers.get("Accept-Encoding", "")
        body = gzip.compress(body, 5) if squeeze else body
        self.send_response(code)
        for name, value in {**HEADERS, "Content-Type": kind, "Content-Length": str(len(body))}.items():
            self.send_header(name, value)
        if squeeze:
            self.send_header("Content-Encoding", "gzip")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, data: Any, code: int = 200) -> None:
        self._send(code, json.dumps(data, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def _error(self, code: int, message: str) -> None:
        self.close_connection = True
        self._json({"error": VAULT.scrub(message)}, code)

    # -------------------------------------------------------- checks
    def _allowed(self, *, api: bool) -> bool:
        """Block other websites (Host, Origin, Sec-Fetch-Site) and other programs or users (key)."""
        self.panel.asked = time.monotonic()
        if self.headers.get("Host") not in self.panel.hosts:
            self._error(403, "Wrong address")
            return False
        origin = self.headers.get("Origin")
        if origin and origin.removeprefix("http://") not in self.panel.hosts or self.headers.get("Sec-Fetch-Site", "none") not in ("same-origin", "none"):
            self._error(403, "Requests from other sites are not allowed")
            return False
        if api and not hmac.compare_digest(self.headers.get("X-Panel-Key", "").encode(), self.panel.key.encode()):
            self._error(401, "Open the panel with its launcher")
            return False
        return True

    # -------------------------------------------------------- routes
    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        api = parts.path.startswith("/api/")
        if parts.path == "/api/ping" and self.headers.get("Host") in self.panel.hosts:
            word = dict(parse_qsl(parts.query)).get("word", "")
            return self._json({"app": "mac-control-panel", "version": __version__, **({"proof": local.proof(self.panel.key, self.panel.port, word)} if re.fullmatch(r"[0-9a-f]{16,64}", word) else {})})
        if not self._allowed(api=api):
            return None
        if not api:
            found = FILES.get(parts.path)
            if not found:
                return self._error(404, "Not found")
            body = (STATIC / found[0]).read_bytes()
            if system.LINUX and found[0] == "index.html":                      # the page shows Ubuntu's own parts and words when it says so
                body = body.replace(b'<html lang="en">', b'<html lang="en" data-system="linux">').replace(b"<title>Mac Control Panel<", b"<title>Control Panel<")
            return self._send(200, body, found[1])
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        return self._guarded(lambda: self._get(parts.path[5:], query))

    do_HEAD = do_GET

    def do_POST(self) -> None:
        entering = self.path == "/api/enter"                  # a page that has no key yet, only a word that works once
        if not self._allowed(api=not entering):
            return None
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._error(411, "Missing length")
        if not 0 <= size <= (1000 if entering else MAX_BODY) or self.headers.get_content_type() != "application/json":
            return self._error(400, "Bad request")
        try:
            body = json.loads(self.rfile.read(size))
        except ValueError:
            return self._error(400, "Bad request")
        if not isinstance(body, dict):
            return self._error(400, "Bad request")
        if entering:
            return self._guarded(lambda: {"key": self.panel.enter(str(body.get("word") or ""))})
        return self._guarded(lambda: self._post(urlsplit(self.path).path[5:], body))

    def _guarded(self, work: Any) -> None:
        try:
            self._json(work())
        except ActionError as error:
            self._json({"error": VAULT.scrub(str(error))}, 409)
        except LookupError:
            self._error(404, "Not found")
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as error:  # noqa: BLE001 - never show a raw traceback in the page
            self._error(500, f"Something went wrong ({type(error).__name__})")

    def _get(self, route: str, query: dict[str, str]) -> Any:
        panel = self.panel
        if route == "snapshot":
            if query.get("since") == str(panel.store.version):
                return {"same": True}
            page = {**panel.store.public(), "release": __version__, "self": VAULT.scrub_data(selfupdate.public()), "iconOff": system.LINUX and _icon_off(), "rules": _rules(), "other": (link.peer() or {}).get("name"), "checkup": {"running": panel.checking.locked(), "schedule": checkup.schedule(), "last": VAULT.scrub_data(checkup.last())}}
            return page
        if route.startswith("jobs/"):
            return panel.runner.jobs[route[5:]]
        if route == "activity":
            return panel.activity.public()
        if route == "library":
            return VAULT.scrub_data(panel.library.search(query.get("q", ""), query.get("domain", ""), max(0, int(query.get("offset", "0") or 0))))
        if route == "text":
            p = panel.store.find(query.get("id", "")) or {}
            if p.get("kind") not in ("skill", "agent", "command", "rule"):
                raise LookupError
            text = read_text(Path(p["path"]) / "SKILL.md" if p["kind"] == "skill" else p["path"], 200_000)
            return {"text": hide(text, prose=True) if text is not None else None}
        if route == "compare":
            if query.get("update"):
                p, _, newer = panel.planner.newer_skill(query["update"])
                first, second = p["path"], newer
            else:
                pair = [panel.store.find(query.get(k, "")) or {} for k in ("a", "b")]
                if any(p.get("kind") not in ("skill", "agent", "command", "rule") for p in pair):
                    raise LookupError
                first, second = pair[0]["path"], pair[1]["path"]
            return VAULT.scrub_data({"files": compare.compare(first, second)})
        if route == "checkup":
            return {"running": panel.checking.locked()}
        if route == "glance":
            panel.look_again()
            return VAULT.scrub_data(glance.glance(panel.store, busy=panel.runner.quiet().locked()))
        if route == "other":
            return VAULT.scrub_data(panel.link.public())
        if route == "other/job":
            return _other(lambda: panel.link.ask("job", peer_id=query.get("peer"), job=query.get("id"))[0])
        if route == "disk":
            return panel.planner.disk.public()
        if route == "projects":
            care = panel.planner.care
            if care.lock.locked() and query.get("since") and query["since"] == str(care.data["when"]):       # asked every second while it checks, and the list can be long
                return {"same": True, "checking": True, "doing": care.doing}
            return VAULT.scrub_data({**care.public(), "projects": [{**p, "path": P.tilde(p["path"]), "parts": [{**part, "cannot": project_update.cannot(p, part), "members": len(part["members"])} for part in p["parts"]]} for p in care.data["projects"]],
                                     "kept": {k: {**v, "path": P.tilde(v["path"])} for k, v in care.data["kept"].items()}})
        if route == "self/sign-in":
            return {"state": panel.sign_in.state, "code": panel.sign_in.code}
        if route == "points":
            return VAULT.scrub_data([{**p, "here": bool(p.get("bad")) or points.from_here(p, panel.store.machine)} for p in points.all_points()])
        if route == "points/compare":
            point = _point(lambda: points.read(query.get("id", "")))
            rows = points.compare(point, panel.store)
            return VAULT.scrub_data({"id": point["id"], "name": point["name"], "time": point["time"], "here": points.from_here(point, panel.store.machine), "machine": point["machine"], "missed": point.get("missed") or [], "rows": [
                {"key": r["key"], "state": r["state"], "note": r["note"], "lock": r["lock"], "keys": points.missing_keys([r["item"]], point, points.ticked(rows, set())) if r["state"] != "added" and not r["lock"] else {},
                 **{k: r["item"].get(k) for k in ("type", "name", "path", "project", "app", "manager", "version")}} for r in rows]})
        if route == "skills/text":
            return {"text": hide(panel.planner.staged_text(query.get("key", ""), query.get("name", "")), prose=True)}
        raise LookupError

    def _other(self, what: str, body: dict[str, Any]) -> Any:
        """The page about the other computer."""
        panel, other = self.panel, self.panel.link
        if what == "wait":
            other.wait()
        elif what == "cancel":
            other.cancel(str(body.get("attempt") or "") or None)
        elif what == "allow":
            other.allow(body.get("yes") is True, body.get("change") is True, body.get("keys") is True, str(body.get("request") or ""))
        elif what == "join":
            other.join(str(body.get("code") or ""), body.get("change") is True, body.get("keys") is True, str(body.get("attempt") or "") or None)
        elif what == "forget":
            other.is_still(body.get("peer"))
            other.forget()
        elif what == "permit":
            other.is_still(body.get("peer"))
            other.permit(**{f"may_{k}": body[k] is True for k in ("change", "keys") if k in body})
        elif what == "look":
            return VAULT.scrub_data({"there": other.ask("look")[0], "mine": link.items(panel.store)})
        elif what == "fetch":
            words, data = other.ask("setup", peer_id=body.get("peer"), keys=body.get("keys") is True)
            return {"id": link.unpack(data, words.get("keys") or {})}
        elif what == "send":
            other.is_still(body.get("peer"))
            with panel.runner.alone():                       # halfway through a change it would hold something that never was
                words, data = link.pack(panel.store, body.get("keys") is True)
            missed = words.pop("missed", [])
            point = other.ask("take", data, peer_id=body.get("peer"), **words)[0]["point"]          # looked at again: putting it together takes a while
            return VAULT.scrub_data({"point": point, "missed": missed, **other.ask("compare", peer_id=body.get("peer"), point=point)[0]})
        elif what == "plan":
            return other.ask("plan", peer_id=body.get("peer"), point=body.get("point"), rows=body.get("rows"), keys=body.get("keys"))[0]
        elif what == "run":
            return other.ask("run", peer_id=body.get("peer"), plan=body.get("plan"), typed=body.get("typed"))[0]
        else:
            raise LookupError
        return VAULT.scrub_data(other.public())

    def _post(self, route: str, body: dict[str, Any]) -> Any:
        panel = self.panel
        if route == "plan":
            return panel.runner.remember(panel.planner.make(body))
        if route == "run":
            return {"job": panel.runner.start(str(body.get("plan")), body.get("typed"))}
        if route == "refresh":
            parts = [p for p in body.get("parts") or [] if p in ("ai", "walk", "tools", "older", "updates")]
            if "updates" in parts:
                panel.look_for_updates(force=True)
            return {"started": bool(parts) and panel.store.refresh_soon(*parts)}
        if route == "checkup/try":
            return {"result": checkup.notify(system.NAME, "Notifications work. This is what the weekly check-up looks like.")}
        if route == "checkup/run":
            return {"started": panel.check()}
        if route == "repair/look":
            return repair.look(panel.planner, body)
        if route == "door":
            return {"word": panel.door(600 if body.get("long") is True else 60)}
        if route == "shown":                                 # the page has put its first screen up, so this version works
            if body.get("release") == __version__:
                versions.works()
            return {"ok": True}
        if route == "restart":
            panel.restart()
            return {"ok": True}
        if route.startswith("other/"):
            return _other(lambda: self._other(route[6:], body))
        if route == "projects/check":
            care, one = panel.planner.care, body.get("id")
            threading.Thread(target=(lambda: care.check_one(str(one))) if one else (lambda: care.check(body.get("older") if isinstance(body.get("older"), bool) else None)), daemon=True).start()
            return {"ok": True}
        if route == "jobs/stop":
            if stop := panel.runner.stops.get(str(body.get("id"))):
                stop.set()
            return {"ok": bool(stop)}
        if route == "disk/measure":
            threading.Thread(target=panel.planner.disk.measure, daemon=True).start()
            return {"ok": True}
        if route == "icon":
            write_private(P.state / "window.json", '{"icon": true}')
            panel.store.version += 1
            return {"ok": True}
        if route == "self/look":
            selfupdate.look(force=True)
            panel.store.version += 1
            return selfupdate.public()
        if route == "self/seen":
            selfupdate.forget_problem()
            panel.store.version += 1
            return {"ok": True}
        if route == "self/sign-in":
            try:
                panel.sign_in.start()
            except selfupdate.UpdateError as error:
                raise ActionError("GitHub’s own tool is not on this " + system.COMPUTER) from error
            return {"ok": True}
        if route == "test":
            with panel.testing:                      # a few at a time, so testing them all does not swamp the Mac
                return panel.planner.test(str(body.get("id")), asked=body.get("sure") is True, shown=str(body["runs"]) if body.get("runs") is not None else None, stamp=str(body["stamp"]) if body.get("stamp") else None)
        if route == "cleanup/keep":
            found = [i for i in panel.store.public()["items"] if i["id"] in (body.get("items") or [])]
            panel.store.kept.change([cleanup.name_of(i) for i in found], bool(body.get("keep")))
            panel.store.version += 1
            return {"ok": True}
        if route == "setups/save":
            places = [panel.store.find(str(i)) for i in body.get("items") or []]
            stay = [n for n in body.get("stay") or [] if isinstance(n, int)]
            if None in places or any(p["kind"] not in ("skill", "mcp") for p in places):  # type: ignore[index]
                raise ActionError("The list has changed since this page loaded. Refresh and try again")
            try:
                panel.store.setups.save(str(body.get("name") or ""), places, body.get("id") or None, stay)  # type: ignore[arg-type]
            except ValueError as error:
                raise ActionError(str(error)) from error
            panel.store.version += 1
            return {"ok": True}
        if route == "setups/delete":
            panel.store.setups.delete(str(body.get("id")))
            panel.store.version += 1
            return {"ok": True}
        if route == "points/save":
            with panel.runner.alone(), panel.store.reading:          # halfway through a change it would hold something that never was
                point = _point(lambda: points.save(panel.store, str(body.get("name") or "")))
            return {"ok": True, "count": len(point["items"]), "keys": len(point["keys"]), "missed": point["missed"], "lost": point["lost"]}
        if route == "points/delete":
            with panel.runner.alone():
                _point(lambda: points.delete(str(body.get("id"))))
            return {"ok": True}
        if route == "points/export":
            file = _point(lambda: points.export(str(body.get("id")), _downloads()))
            system.reveal(str(file))
            return {"file": P.tilde(file)}
        if route == "points/open":
            file = P.expand(str(body.get("path") or "").strip())
            if not file.is_file():
                raise ActionError("There is no file there")
            return {"id": _point(lambda: points.bring_in(file))["id"]}
        if route == "skills/fetch":
            return panel.planner.fetch_skills(str(body.get("source", "")))
        if route == "activity/size":
            return {"size": panel.activity.kept(str(body.get("id")))}
        if route == "activity/forget":
            with panel.runner.alone():                   # not while an Undo is putting back what is in it
                return {"freed": panel.activity.forget(str(body.get("id")))}
        if route == "open":
            p = panel.store.find(str(body.get("id"))) or {}
            if p.get("kind") != "macapp":
                raise LookupError
            if system.LINUX:
                from . import linuxapps
                if not linuxapps.launch(p):
                    raise ActionError(f"{p['name']} has no entry in the app menu, so it can’t be opened from here")
                return {"ok": True}
            store_page = body.get("store") and p.get("store_id")
            subprocess.run(["/usr/bin/open", f"macappstore://apps.apple.com/app/id{int(p['store_id'])}" if store_page else p["path"]], timeout=10, check=False, stdin=subprocess.DEVNULL)
            return {"ok": True}
        if route == "updater" and system.LINUX:
            from . import linuxapps
            if not (command := linuxapps.updater()) or not system.start(*command):
                raise ActionError("Software Updater is not on this computer. Run in Terminal: sudo apt update, and then sudo apt upgrade")
            return {"ok": True}
        if route == "ask":
            return VAULT.scrub_data(ask.answer(str(body.get("text") or ""), panel.store.public(), panel.activity.public()))
        if route == "reveal":
            p = panel.store.find(str(body.get("id")))
            if not p:
                raise LookupError
            system.reveal(p["path"])
            return {"ok": True}
        raise LookupError


__all__ = ["Panel", "lookup"]
