"""The panel as a normal Ubuntu app: one window around the local web page, opened from its icon.

It starts the panel's own server when none is running, and stops only the one it started. It uses GTK and WebKit, which the
Ubuntu package brings along. Without them the panel opens in the browser instead.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.parse import urlsplit

from .. import __version__, local, system, versions
from ..paths import BASE, P, private_dir, write_private

NAME = "control-panel"


def _start(port: int, *more: str) -> subprocess.Popen[bytes]:
    log = private_dir(P.state) / "app.log"
    with os.fdopen(os.open(log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as errors:
        return subprocess.Popen([*system.launcher(BASE), "--port", str(port), *more], cwd=BASE, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errors)


class _Child:
    """The server this window started before it renewed itself. It is still our child, only the object for it is gone."""

    def __init__(self, pid: int) -> None:
        self.pid, self.code = pid, None

    def poll(self) -> int | None:
        if self.code is None:
            try:
                done, code = os.waitpid(self.pid, os.WNOHANG)
                self.code = code if done else None
            except ChildProcessError:
                self.code = 0
        return self.code

    def terminate(self) -> None:
        if self.poll() is None:
            os.kill(self.pid, signal.SIGTERM)


def _why() -> str:
    try:
        return (P.state / "app.log").read_text(errors="replace")[-600:].strip()
    except OSError:
        return ""


def _ask(port: int, route: str, body: dict[str, Any] | None = None, child: int | None = None) -> dict[str, Any]:
    try:
        return local.ask(port, route, body, timeout=20, child=child)
    except (OSError, ValueError):
        return {}


def _tray(gio: Any, glib: Any) -> Any:
    """The library for an icon in the top bar, when it is installed and this desktop shows such icons (Ubuntu's does)."""
    try:
        import gi
        gi.require_version("AyatanaAppIndicator3", "0.1")
        from gi.repository import AyatanaAppIndicator3
        shown = gio.bus_get_sync(gio.BusType.SESSION).call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner", glib.Variant("(s)", ("org.kde.StatusNotifierWatcher",)), None, 0, 2000)
        return AyatanaAppIndicator3 if shown.unpack()[0] else None
    except (ImportError, ValueError, glib.Error):
        return None


def _kept(change: dict[str, Any] | None = None) -> dict[str, Any]:
    """Whether the icon is wanted. It is, until the person switches it off."""
    file = P.state / "window.json"
    try:
        data = {"icon": True, **json.loads(file.read_text())}
    except (OSError, ValueError):
        data = {"icon": True}
    if change:
        data |= change
        private_dir(P.state)
        write_private(file, json.dumps(data))
    return data


def _autostart() -> Path:
    return P.expand(".config/autostart/control-panel.desktop")


ICONS = {"good": "emblem-ok-symbolic", "look": "dialog-warning-symbolic", "update": "software-update-available-symbolic", "unsure": "dialog-question-symbolic", "busy": "emblem-synchronizing-symbolic"}


def run(port: int, hidden: bool = False) -> int:
    mine = os.environ.pop("CONTROL_PANEL_SERVER", "")
    if os.environ.get("CONTROL_PANEL_REOPENED") == __version__:
        del os.environ["CONTROL_PANEL_REOPENED"]                          # it worked, so the next update may do it again
    os.environ.setdefault("WEBKIT_DISABLE_DMABUF_RENDERER", "1")          # with some graphics drivers the window would stay empty
    try:
        import gi
        gi.require_version("Gdk", "3.0")
        gi.require_version("Gtk", "3.0")
        gi.require_version("WebKit2", "4.1")
        from gi.repository import Gdk, Gio, GLib, Gtk, WebKit2
    except (ImportError, ValueError):
        try:
            system.open_address(local.door(port))
        except (OSError, ValueError, KeyError):
            _start(port, "--in-browser")
        versions.window_works()                              # there is no window to wait for, so three times in the browser is not three times nothing
        return 0

    GLib.set_prgname(NAME)                                                # ties the window to its icon in the dock
    GLib.set_application_name(system.NAME)

    class App(Gtk.Application):
        def __init__(self) -> None:
            super().__init__(application_id="local.controlpanel.Window", flags=Gio.ApplicationFlags.FLAGS_NONE)
            self.window: Gtk.ApplicationWindow | None = None
            self.server: subprocess.Popen[bytes] | _Child | None = _Child(int(mine)) if mine else None
            self.library = self.sign = None
            self.said: dict[str, Any] = {}
            self.hidden = hidden

        def do_startup(self) -> None:
            Gtk.Application.do_startup(self)
            for name, keys, work in (("quit", ["<Primary>q"], lambda *_: self.quit()), ("reload", ["<Primary>r", "F5"], lambda *_: self.show()), ("close", ["<Primary>w"], lambda *_: self.window and self.window.close()),
                                     ("larger", ["<Primary>plus", "<Primary>equal"], lambda *_: self.zoom(0.1)), ("smaller", ["<Primary>minus"], lambda *_: self.zoom(-0.1)), ("normal", ["<Primary>0"], lambda *_: self.zoom(0))):
                action = Gio.SimpleAction.new(name, None)
                action.connect("activate", work)
                self.add_action(action)
                self.set_accels_for_action(f"app.{name}", keys)

        def do_activate(self) -> None:
            if self.window:                                               # the icon was clicked again
                self.open()
                return
            self.window = Gtk.ApplicationWindow(application=self, title=system.NAME, icon_name=NAME)
            self.window.set_default_size(1320, 860)
            self.window.set_size_request(720, 480)
            self.page = WebKit2.WebView()
            self.page.connect("decide-policy", self.decide)
            self.page.connect("context-menu", lambda *_: False)
            self.page.connect("load-changed", self.loaded)
            self.window.add(self.page)
            self.window.connect("delete-event", self.closing)
            self.page.show()
            self.library = _tray(Gio, GLib)
            self.icon()
            if not (self.hidden and self.sign):
                self.window.show_all()
            GLib.timeout_add_seconds(60, self.look)
            self.starts: list[float] = []
            if self.version():
                self.show()
                GLib.timeout_add_seconds(2, self.watch)
            else:
                self.begin()

        def version(self) -> str | None:
            """Which version answers, when it is ours: it shows that, or it is the server this window started."""
            return local.who(port, self.child())

        def child(self) -> int | None:
            return self.server.pid if self.server and self.server.poll() is None else None

        def begin(self) -> None:
            self.starts.append(time.monotonic())
            self.server = _start(port, "--no-open", "--with-parent")
            self.tries = 160
            GLib.timeout_add(250, self.wait)

        def watch(self) -> bool:
            """A new version that stops by itself is started again; after two tries it gives way to the one before (see versions.py)."""
            if self.server and self.server.poll() is not None and self.window:
                if sum(1 for t in self.starts if time.monotonic() - t < 120) < 4:
                    self.begin()
                else:
                    self.fail("The panel stopped", _why() or "Open Terminal and run control-panel to see why.")
                return False
            return True

        def wait(self) -> bool:
            if self.version():
                self.show()
                GLib.timeout_add_seconds(2, self.watch)
                return False
            self.tries -= 1
            if self.server and self.server.poll() is not None and sum(1 for t in self.starts if time.monotonic() - t < 120) < 4:
                self.begin()
                return False
            if self.tries <= 0 or (self.server and self.server.poll() is not None):
                self.fail("The panel could not start", _why() or "Open Terminal and run control-panel to see why.")
                return False
            return True

        def show(self) -> None:
            if not self.version():                                       # also for Reload: after the panel stopped, another program can be in its place, and the address holds the key
                if not self.child():
                    self.begin()
                return
            try:
                self.page.load_uri(f"http://127.0.0.1:{port}/#key={local.access_key()}")
                GLib.timeout_add_seconds(3, lambda: self.look() and False)
            except OSError as error:
                self.fail("The panel’s key could not be read", str(error))

        # The icon in the top bar. While it is there, closing the window leaves the panel running behind it.
        def icon(self) -> None:
            if not self.library or not _kept()["icon"]:
                if self.sign:
                    self.sign.set_status(self.library.IndicatorStatus.PASSIVE)
                self.sign = None
                return
            name = ICONS.get(self.said.get("state", ""), "content-loading-symbolic")
            if not self.sign:
                self.sign = self.library.Indicator.new(NAME, name, self.library.IndicatorCategory.APPLICATION_STATUS)
                self.sign.set_title(system.NAME)
            title = str(self.said.get("title") or "The panel is starting")
            self.sign.set_icon_full(name, f"{system.NAME}: {title}")
            menu = Gtk.Menu()

            def add(text: str, work: Any = None, on: bool | None = None) -> None:
                item = Gtk.MenuItem(label=text) if on is None else Gtk.CheckMenuItem(label=text, active=on)
                item.set_sensitive(work is not None)
                if work:
                    item.connect("activate", lambda *_: work())
                menu.append(item)
            add(title)
            for line in self.said.get("lines") or []:
                add(line["text"], lambda place=line["page"]: self.open(place))
            menu.append(Gtk.SeparatorMenuItem())
            add(f"Open {system.NAME}", self.open)
            if self.said.get("updates"):
                add("Update everything safely…", lambda: self.open("updates/all"))
            add("Check now", self.check)
            menu.append(Gtk.SeparatorMenuItem())
            add("Open when I sign in", self.at_sign_in, _autostart().exists())
            add("Keep in the top bar", self.no_icon, True)
            menu.append(Gtk.SeparatorMenuItem())
            add("Quit", self.quit)
            menu.show_all()
            self.sign.set_menu(menu)
            self.sign.set_status(self.library.IndicatorStatus.ACTIVE)

        def look(self) -> bool:
            ours = self.server and self.server.poll() is None

            def work() -> None:
                said = _ask(port, "glance", None, self.child())
                GLib.idle_add(self.heard, said)
            if not self.sign and self.library and _kept()["icon"]:       # switched on again from the page
                self.icon()
            if self.sign:
                threading.Thread(target=work, daemon=True).start()
            return True

        def heard(self, said: dict[str, Any]) -> bool:
            if self.sign and said != self.said:                          # only then, so an open menu is not taken away
                self.said = said
                self.icon()
            return False

        def check(self) -> None:
            threading.Thread(target=_ask, args=(port, "refresh", {"parts": ["walk", "tools", "updates"]}), daemon=True).start()

        def open(self, place: str = "") -> None:
            self.window.show_all()
            self.window.present()
            if place:
                self.page.evaluate_javascript(f"location.hash = '#/{place}'", -1, None, None, None, None, None)

        def closing(self, *_: Any) -> bool:
            if not self.sign:
                return False
            self.window.hide()
            return True

        def no_icon(self) -> None:
            _kept({"icon": False})
            self.icon()
            self.open()                                                   # without the icon there would be no way back

        def at_sign_in(self) -> None:
            file = _autostart()
            if file.exists():
                file.unlink()
            else:
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(f"[Desktop Entry]\nType=Application\nName={system.NAME}\nExec=control-panel --window --hidden\nIcon={NAME}\nX-GNOME-Autostart-enabled=true\n")
            self.icon()

        def loaded(self, page: WebKit2.WebView, event: WebKit2.LoadEvent) -> None:
            """After an update the panel runs a new version. This window then starts over as that one too; the process, and so its server, stays."""
            if event == WebKit2.LoadEvent.FINISHED:
                versions.window_works()
            if event == WebKit2.LoadEvent.FINISHED and (now := self.version()) and now != __version__ and "CONTROL_PANEL_REOPENED" not in os.environ:
                argv = [*system.launcher(BASE), "--window", "--port", str(port), *([] if self.window.get_visible() else ["--hidden"])]
                os.chdir(BASE)
                os.execve(argv[0], argv, {**os.environ, "CONTROL_PANEL_REOPENED": now, "CONTROL_PANEL_SERVER": str(self.server.pid) if self.server and self.server.poll() is None else ""})

        def zoom(self, step: float) -> None:
            self.page.set_zoom_level(min(2.0, max(0.5, self.page.get_zoom_level() + step)) if step else 1.0)

        def decide(self, page: WebKit2.WebView, decision: WebKit2.PolicyDecision, kind: WebKit2.PolicyDecisionType) -> bool:
            """Links to other sites open in the normal browser; this window only ever shows the panel."""
            if kind not in (WebKit2.PolicyDecisionType.NAVIGATION_ACTION, WebKit2.PolicyDecisionType.NEW_WINDOW_ACTION):
                return False
            address = decision.get_navigation_action().get_request().get_uri() or ""
            parts = urlsplit(address)
            if kind == WebKit2.PolicyDecisionType.NAVIGATION_ACTION and parts.hostname == "127.0.0.1" and parts.port == port:
                return False
            if parts.scheme == "https":
                Gtk.show_uri_on_window(self.window, address, Gdk.CURRENT_TIME)
            decision.ignore()
            return True

        def fail(self, title: str, text: str) -> None:
            box = Gtk.MessageDialog(transient_for=self.window, modal=True, message_type=Gtk.MessageType.ERROR, buttons=Gtk.ButtonsType.CLOSE, text=title)
            box.format_secondary_text(text)
            box.run()
            box.destroy()
            self.quit()

        def do_shutdown(self) -> None:
            if self.server and self.server.poll() is None:
                self.server.terminate()                                   # it finishes a change that is under way first
            Gtk.Application.do_shutdown(self)

    if not Gtk.init_check(sys.argv)[0]:
        print("There is no desktop to open a window on. Run: control-panel --no-open", file=sys.stderr)
        return 1
    return App().run(None)
