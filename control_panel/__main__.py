"""python3 -m control_panel [--port N] [--no-open] [--make-app]"""

from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
import time
from typing import Any

from . import local, system, versions

PORT = 4747
ONCE = "This address works once, in the next ten minutes. Run this again for a new one."


def _stop_with_parent(panel: Any) -> None:
    """The Mac app starts this server; when the app is gone, even after a crash, the server goes too."""
    parent = os.getppid()
    while os.getppid() == parent:
        time.sleep(2)
    panel.server.shutdown()


def _stop_when_left(panel: Any) -> None:
    """In a browser there is no window to close, so the server stops when no page has asked it anything for ten minutes."""
    while time.monotonic() - panel.asked < 600 or panel.checking.locked():
        time.sleep(20)
    panel.server.shutdown()


def main() -> int:
    parser = argparse.ArgumentParser(prog="control_panel", description="Local control panel for the skills, MCP servers, plugins and developer tools on this computer.")
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--no-open", action="store_true", help="do not open the browser")
    parser.add_argument("--with-parent", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--self-test", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--checkup", action="store_true", help="do the weekly check-up once, show a notification if it found something, and stop")
    if system.LINUX:
        parser.add_argument("--window", action="store_true", help="open the panel in a window of its own; the app icon does this")
        parser.add_argument("--hidden", action="store_true", help=argparse.SUPPRESS)
        parser.add_argument("--in-browser", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--make-deb", action="store_true", help=argparse.SUPPRESS if system.LINUX else "make the file that installs the panel on Ubuntu, and stop")
    parser.add_argument("--make-release", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--make-public", metavar="FOLDER", help=argparse.SUPPRESS)
    parser.add_argument("--make-app", action="store_true", help=argparse.SUPPRESS if system.LINUX else "put “Mac Control Panel” in your Applications folder and stop")
    args = parser.parse_args()
    versions.hand_over(sys.argv[1:])                   # does not come back when a newer copy was downloaded
    from . import actions, project_update
    from .server import Panel
    again = os.environ.pop("CONTROL_PANEL_AGAIN", None)
    if args.self_test:
        from .selfupdate import self_test
        return self_test()
    if args.make_release:
        from .app.build_release import build as build_release, committed
        committed()
        print("\n".join(f"Made {file}" for file in build_release()))
        if system.LINUX:
            print("The one for the Mac can only be made on a Mac.")
        else:
            from .app.build_mac import make
            print(f"Made {make()}")
        return 0
    if args.make_public:
        from .app.build_public import build as build_public
        from .app.build_release import committed
        committed()
        print(f"Put the program in {build_public(args.make_public)}. Look at it, then commit it there")
        return 0
    if args.make_deb:
        from .app.build_deb import build as build_deb
        print(f"Made {build_deb()}")
        return 0
    if args.make_app and system.LINUX:
        print("That makes the Mac app. On Ubuntu, install the file that --make-deb makes.", file=sys.stderr)
        return 1
    if args.make_app:
        from .app.build import build
        print(f"Made {build()}\nOpen it once, then right-click its Dock icon and choose Options, Keep in Dock.")
        return 0
    if system.LINUX:
        if args.window:
            from .app.window import run
            return run(args.port, args.hidden)
        system.use_login_path()
    if args.checkup:
        from .checkup import from_schedule
        return from_schedule(args.port)
    try:
        panel = Panel(args.port)
    except OSError as error:
        if not local.who(args.port):
            print(f"Could not start on port {args.port}: {error.strerror}. Another program uses it, or a panel from before an update is still open. Quit that, or try --port {args.port + 1}", file=sys.stderr)
            return 1
        try:
            door = local.door(args.port, long=args.no_open)
        except (OSError, ValueError, KeyError):
            print("The control panel is running, but it did not answer. Try again in a moment.", file=sys.stderr)
            return 1
        print("The control panel is already running." + (f"\nOpen it with: {door}\n{ONCE}" if args.no_open and not args.with_parent else ""))
        if not args.no_open:
            system.open_address(door)
        return 0
    panel.store.refresh_soon("walk", "tools")
    panel.look_for_updates()
    panel.link.start()
    project_update.sweep()
    actions.sweep(panel.activity)
    print(f"{system.NAME} is running at http://127.0.0.1:{panel.port}/\nKeep this window open while you use it. Press Control-C to stop.", flush=True)
    if not args.no_open:
        system.open_address(panel.url())
    elif not args.with_parent and not again:               # after an update the page that was open goes on by itself
        print(f"Open it with: {panel.url(600)}\n{ONCE}", flush=True)
    if args.with_parent:
        threading.Thread(target=_stop_with_parent, args=(panel,), daemon=True).start()
    if system.LINUX and args.in_browser:
        threading.Thread(target=_stop_when_left, args=(panel,), daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=panel.server.shutdown, daemon=True).start())
    try:
        panel.server.serve_forever()
    except KeyboardInterrupt:
        pass
    panel.server.server_close()
    panel.link.stop()
    if panel.again:
        with panel.runner.quiet():                     # a change that is still running finishes first
            versions.again([*(a for a in sys.argv[1:] if a != "--no-open"), "--no-open"])
    print("\nStopped.", flush=True)
    return 0                      # Python waits here for a change that is still running, so it is never cut off half-way


if __name__ == "__main__":
    sys.exit(main())
