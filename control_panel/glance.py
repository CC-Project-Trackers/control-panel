"""One look for the menu bar: is all well, and if not, what is it? Reads only what the last scan and tests already found."""

from __future__ import annotations

import shutil
import time
from typing import Any

from . import __version__, checkup, selfupdate, system
from .paths import P

FULL = 0.05                                              # less free than this part of the disk needs a look
OLD = 3                                                  # days without a full look


def glance(store: Any, *, busy: bool = False) -> dict[str, Any]:
    """`state`: "good", "look" (something needs you), "update" (only updates), "unsure" (nothing found, but not everything was looked at) or "busy" (a change is running)."""
    found = checkup.findings(store)["found"]
    lines = []

    def count(what: str, one: str, many: str, page: str) -> None:
        names = {f["name"] for f in found if f["what"] == what}
        if names:
            lines.append({"text": f"{one}: {next(iter(names))}" if len(names) == 1 else many.format(len(names)), "page": page})
    count("server", "A server is not working", "{} servers are not working", "overview")
    count("key", "A key others could read", "{} keys others could read", "safety")
    broken = [a["title"] for a in store.public()["attention"] if a["type"] == "file" or a["type"] == "broken" and a["kind"] != "mcp"]
    if broken:
        lines.append({"text": f"Broken: {broken[0]}" if len(broken) == 1 else f"{len(broken)} broken links or files", "page": "overview"})
    use = shutil.disk_usage(P.home)
    if use.free < use.total * FULL:
        lines.append({"text": f"The disk is almost full: {use.free / 1e9:.0f} GB free", "page": "disk"})
    trouble = len(lines)
    own = selfupdate.public()["latest"]
    updates = {f["name"] for f in found if f["what"] == "update"} - {system.NAME}
    if updates:
        lines.append({"text": f"{len(updates)} update{'s' if len(updates) != 1 else ''} available", "page": "updates"})
    if own:
        lines.append({"text": f"{system.NAME} {own} is out", "page": "updates"})
    missed = [*store.missed, *(w for group in store.warnings.values() for w in group)]          # a list that did not come still shows what it had before
    unsure = len(missed)
    looked = min((store.times[t] for t in ("ai", "updates") if store.times.get(t)), default=None)
    days = int((time.time() - looked) / 86400) if looked else 0
    if unsure:
        lines.append({"text": f"{unsure} thing{'s' if unsure != 1 else ''} could not be checked: {', '.join(missed[:2])}{'…' if unsure > 2 else ''}", "page": "updates"})
    if store.stopped:
        lines.append({"text": "The last scan stopped part-way", "page": "overview"})
    if days >= OLD:
        lines.append({"text": f"The last full look was {days} days ago", "page": "updates"})
    first = not store.times.get("ai")                       # nothing was looked at yet, so nothing can be said to be well
    fine = "Looking for the first time" if first else "All is well" if not (unsure or store.stopped or days >= OLD) else f"Nothing found, but {unsure} thing{'s' if unsure != 1 else ''} could not be checked" if unsure else "Nothing found, but this is not up to date"
    state = "busy" if busy else "look" if trouble else "update" if updates or own else "good" if fine == "All is well" else "unsure"
    title = "A change is running" if busy else f"{trouble} thing{'s' if trouble != 1 else ''} to look at" if trouble else fine
    return {"version": __version__, "state": state, "title": title, "lines": lines, "updates": len(updates), "scanned": store.times.get("ai")}
