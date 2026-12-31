"""The weekly check-up: scan, look for updates, exposed keys and broken servers, and say so. It installs and changes nothing."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import time
from typing import Any

from . import local, safe_updates, selfupdate, system
from .paths import BASE, P, app_bundle, private_dir, spare, write_private
from .redact import VAULT

LABEL = "local.mac-control-panel.checkup"
TIMER = "control-panel-checkup"
DAYS = ("Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday")


def plist() -> Path:
    """The file that holds the schedule: a launchd job on a Mac, a systemd timer on Ubuntu."""
    if system.LINUX:
        return P.expand(f".config/systemd/user/{TIMER}.timer")
    return P.expand(f"Library/LaunchAgents/{LABEL}.plist")


def _file() -> Path:
    return P.state / "checkup.json"


def last() -> dict[str, Any] | None:
    try:
        return json.loads(_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def schedule() -> dict[str, int] | None:
    """When it runs, or None when it is switched off."""
    if system.LINUX:
        try:
            when = re.search(r"(?m)^OnCalendar=(\w{3}) \*-\*-\* (\d\d):00:00$", plist().read_text())
        except OSError:
            return None
        return {"day": [d[:3] for d in DAYS].index(when.group(1)), "hour": int(when.group(2))} if when and when.group(1) in {d[:3] for d in DAYS} else None
    try:
        when = plistlib.loads(plist().read_bytes())["StartCalendarInterval"]
        return {"day": int(when["Weekday"]), "hour": int(when["Hour"])}
    except (OSError, ValueError, KeyError, plistlib.InvalidFileException):
        return None


def job(day: int, hour: int) -> bytes:
    if system.LINUX:
        return (f"[Unit]\nDescription=Weekly check-up of the Control Panel\n\n[Timer]\nOnCalendar={DAYS[day][:3]} *-*-* {hour:02}:00:00\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n").encode()
    return plistlib.dumps({
        "Label": LABEL, "ProgramArguments": [str(BASE / "control_panel/Open Control Panel.command"), "--checkup"],
        "StartCalendarInterval": {"Weekday": day, "Hour": hour, "Minute": 0}, "ProcessType": "Background",
        "StandardOutPath": str(P.state / "checkup.log"), "StandardErrorPath": str(P.state / "checkup.log"),
    })


def install(data: bytes | None) -> bytes | None:
    """Switch the schedule on (with this job) or off (None). Gives back the job that was there before."""
    file = plist()
    before = file.read_bytes() if file.exists() else None
    if system.LINUX:
        _install_timer(file, data)
        return before
    domain = f"gui/{os.getuid()}"
    if P.real_home:
        done = subprocess.run(["/bin/launchctl", "bootout", f"{domain}/{LABEL}"], capture_output=True, text=True, timeout=20)
        if data is None and done.returncode:
            there = subprocess.run(["/bin/launchctl", "print", f"{domain}/{LABEL}"], capture_output=True, text=True, timeout=20)
            if there.returncode == 0:
                raise OSError(f"macOS did not switch the schedule off ({(done.stderr or done.stdout).strip()[:200]}), so it is still on")
            if there.returncode != 113 and "could not find" not in f"{there.stderr}{there.stdout}".lower():          # 113 is how it says that there is none
                raise OSError("macOS did not say whether the schedule is off, so nothing was changed. Try again in a moment")
    if data is None:
        file.unlink(missing_ok=True)
        return before
    start = lambda: subprocess.run(["/bin/launchctl", "bootstrap", domain, str(file)], capture_output=True, text=True, timeout=20)  # noqa: E731
    try:
        file.parent.mkdir(parents=True, exist_ok=True)
        tmp = spare(file)
        tmp.write_bytes(data)
        os.replace(tmp, file)
    except OSError:
        if P.real_home and before is not None:               # it was taken off above, and its file is still the old one
            start()
        raise
    if P.real_home:
        done = start()
        if done.returncode:
            again = None
            if before is None:
                file.unlink()
            else:                                        # the schedule there was goes on as it did
                file.write_bytes(before)
                again = start()
            raise OSError(f"macOS did not accept the schedule ({(done.stderr or done.stdout).strip()[:200]})" + ("" if again is None else ", so the one you had was put back" if not again.returncode else ". The one you had could not be put back either, so nothing runs by itself now"))
    return before


# ------------------------------------------------------------------ doing it
def run(store: Any, test: Any, *, scan: bool = True) -> dict[str, Any]:
    """`test` checks one server by its id. Only servers for the whole Mac are tested: a project's own server is left to that project."""
    if scan:
        store.refresh("walk", "tools", "updates")
        selfupdate.look(force=True)
    skipped = []
    for p in safe_updates.servers(store.active):
        try:
            said = test(p["id"])
            if isinstance(said, dict) and said.get("state") in ("sign-in", "unknown"):
                skipped.append(f"the server {p['name']}" + (" (it needs a sign-in)" if said["state"] == "sign-in" else ""))
        except Exception:  # noqa: BLE001 - a server that can't be tested must not stop the check-up
            skipped.append(f"the server {p['name']}")
    report = findings(store)
    before = last() or {}
    report["missed"] = list(dict.fromkeys([*report["missed"], *skipped, *(w for group in store.warnings.values() for w in group), *(["a newer version of the panel itself"] if selfupdate.public()["problem"] else [])]))
    report["newly"] = [m for m in report["missed"] if m not in (before.get("missed") or [])]
    known = {(f["what"], f["name"], f["detail"]) for f in before.get("found", [])}
    for f in report["found"]:
        f["new"] = (f["what"], f["name"], f["detail"]) not in known
    private_dir(P.state)
    write_private(_file(), json.dumps(VAULT.scrub_data(report), ensure_ascii=False))
    store.version += 1
    return report


def findings(store: Any) -> dict[str, Any]:
    found = []
    data = store.public()
    old_projects = {q["path"] for q in data["projects"] if q["archived"] or q.get("older")}
    for item in data["items"]:
        for p in item["placements"]:
            if p.get("update") and (not p["update"]["blocked"] or p["update"].get("yours")):
                found.append({"what": "update", "name": item["name"], "detail": str(p["update"]["latest"]) + (". " + p["update"]["blocked"] if p["update"]["blocked"] else ""), "item": item["id"]})
            if item["kind"] != "mcp" or p.get("project") in old_projects:
                continue
            risk = p.get("risks") or {}
            if risk.get("git") or risk.get("open"):
                found.append({"what": "key", "name": item["name"], "item": item["id"],
                              "detail": f"{p['path']} holds a key and " + ("is kept in git" if risk.get("git") else f"other accounts on this {system.COMPUTER} can read it")})
            if p["scope"] == "user" and not item["bundle"]:
                if p["status"] == "broken":
                    found.append({"what": "server", "name": item["name"], "detail": p.get("problem") or f"Its command is not on this {system.COMPUTER}", "item": item["id"]})
                elif (p.get("test") or {}).get("state") == "failed":
                    found.append({"what": "server", "name": item["name"], "detail": p["test"]["note"], "item": item["id"]})
    found += [{"what": "file", "name": P.tilde(u["path"]), "detail": f"It has a mistake in it, so apps can’t read it: {u['problem']}", "item": None} for u in store.unread]
    if own := selfupdate.public()["latest"]:
        found.append({"what": "update", "name": system.NAME, "detail": own, "item": None})
    unique = {(f["what"], f["name"], f["detail"]): f for f in found}
    return {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "found": list(unique.values()), "missed": store.missed}


def message(report: dict[str, Any]) -> tuple[str, str] | None:
    """What the notification says, or None when there is nothing to say."""
    words = {"server": ("server is not working", "servers are not working"), "file": ("settings file with a mistake", "settings files with a mistake"), "key": ("exposed key", "exposed keys"), "update": ("update", "updates")}
    parts = [f"{n} {words[w][n != 1]}" for w in words if (n := sum(1 for f in report["found"] if f["what"] == w))]
    if not parts:                                            # the same ones every week are no news
        newly = report.get("newly") or []
        return ("Weekly check-up: not everything could be checked", f"{', '.join(newly[:3])}{f' and {len(newly) - 3} more' if len(newly) > 3 else ''}.") if newly else None
    new = [f["name"] for f in report["found"] if f["new"] and f["what"] != "update"] or [f["name"] for f in report["found"] if f["new"]]
    names = list(dict.fromkeys(new))
    return "Weekly check-up: " + ", ".join(parts), f"New: {', '.join(names[:3])}{f' and {len(names) - 3} more' if len(names) > 3 else ''}." if names else "Nothing new since last time."


def _install_timer(file: Path, data: bytes | None) -> None:
    """`Persistent` in the timer makes it run at the next sign-in when the computer was off at the time."""
    service = file.with_suffix(".service")
    before = {f: f.read_bytes() if f.exists() else None for f in (file, service)}
    if data is None:
        if P.real_home and (done := system.user_service("disable", "--now", file.name)).returncode and (state := system.user_service("is-active", file.name).stdout.strip()) not in ("inactive", "failed", "unknown"):
            raise OSError(f"Ubuntu did not switch the schedule off ({(done.stderr or done.stdout).strip()[:200]}), so {'it is still on' if state else 'nobody can tell whether it is still on. Nothing was changed'}")
        for old in (file, service):
            old.unlink(missing_ok=True)
        if P.real_home:
            system.user_service("daemon-reload")
        return
    command = " ".join('"' + word.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"' for word in [*system.launcher(BASE), "--checkup"])
    file.parent.mkdir(parents=True, exist_ok=True)
    text = (f"[Unit]\nDescription=Weekly check-up of the Control Panel\n\n[Service]\nType=oneshot\nWorkingDirectory={str(BASE).replace('%', '%%')}\nExecStart={command}\nNice=10\n")
    for target, content in ((service, text.encode()), (file, data)):
        tmp = spare(target)
        tmp.write_bytes(content)
        os.replace(tmp, target)
    if P.real_home:
        system.user_service("daemon-reload")
        done = system.user_service("enable", "--now", file.name)
        if done.returncode:
            for old, text in before.items():             # the schedule there was goes on as it did
                old.unlink(missing_ok=True) if text is None else old.write_bytes(text)
            if before[file] is not None:
                system.user_service("daemon-reload")
                again = system.user_service("enable", "--now", file.name)
            raise OSError(f"Ubuntu did not accept the schedule ({(done.stderr or done.stdout).strip()[:200]})" + ("" if before[file] is None else ", so the one you had was put back" if not again.returncode else ". The one you had could not be put back either, so nothing runs by itself now"))


def helper() -> str | None:
    """The Mac app's program, if it is new enough to know --notify and --understand. An older one would just open a window."""
    program = app_bundle() / "Contents/MacOS/control-panel"
    try:
        version = plistlib.loads((program.parent.parent / "Info.plist").read_bytes())["CFBundleShortVersionString"]
        return str(program) if [int(n) for n in version.split(".")] >= [0, 3, 0] and program.exists() else None
    except (OSError, ValueError, KeyError, plistlib.InvalidFileException):
        return None


def notify(title: str, text: str) -> str:
    """Through the Mac app when it is there, so a click opens the panel. Says how it went."""
    if system.LINUX:
        return system.notify(title, text)
    app = helper()
    if app:
        try:
            done = subprocess.run([app, "--notify", title, text], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
            if done.stdout.strip() in ("sent", "denied"):
                return done.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    script = "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run"
    done = subprocess.run(["/usr/bin/osascript", "-e", script, title, text], capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
    return "sent" if done.returncode == 0 else "failed"


def may_notify() -> None:
    """Have macOS ask whether the panel may send notifications, while the person is here to answer."""
    app = helper()
    if app and P.real_home:
        subprocess.Popen([app, "--may-notify"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def from_schedule(port: int) -> int:
    """What the schedule starts. An open panel does the work itself, so two programs never scan at once."""
    def ask(path: str, body: dict[str, Any] | None = None) -> Any:
        return local.ask(port, path, body)
    began, report, waiting = datetime.now(timezone.utc).isoformat(timespec="seconds"), None, False
    try:
        ask("checkup/run", {})                           # when it is checking already, that one is as good
        waiting = True
        for _ in range(900):
            time.sleep(2)
            if not ask("checkup").get("running"):
                waiting = False
                break
        found = last()
        report = found if found and str(found.get("time")) >= began else None
    except (OSError, ValueError):                        # not open, or it was closed halfway
        waiting = False
    if waiting:
        print(f"{datetime.now().isoformat(timespec='seconds')} The open panel is still checking", flush=True)
        return 0
    if not report:
        from .actions import Activity, Planner
        from .snapshot import Store
        store = Store()
        report = run(store, Planner(store, Activity()).test)
    said = message(report) if report else None
    print(f"{datetime.now().isoformat(timespec='seconds')} {said[0] if said else 'Nothing to report'}" + (f" [{notify(*said)}]" if said else ""), flush=True)
    return 0
