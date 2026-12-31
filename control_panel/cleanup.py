"""What could go: leftovers, broken things and things nothing has used, in small groups to look through one at a time."""

from __future__ import annotations

from datetime import date, timedelta
import json
import os
from typing import Any

from . import system
from .paths import P, inside, private_dir, write_private

DAYS = 30


class Kept:
    """Items the person chose to keep, so they are not suggested again."""

    @property
    def _file(self):
        return P.state / "keep.json"

    def all(self) -> set[str]:
        try:
            data = json.loads(self._file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return set()
        return set(data) if isinstance(data, list) else set()

    def change(self, items: list[str], keep: bool) -> None:
        now = self.all() | set(items) if keep else self.all() - set(items)
        private_dir(P.state)
        write_private(self._file, json.dumps(sorted(now)))


def name_of(item: dict[str, Any]) -> str:
    """Stays the same when a rescan gives the item new places."""
    return f"{item['kind']}:{item['name'].lower()}"


def groups(items: list[dict[str, Any]], old_projects: set[str], missing_apps: dict[str, str], kept: set[str], today: date | None = None, since: str | None = "") -> list[dict[str, Any]]:
    """`items` are the finished rows of the page, with their usage. `missing_apps` is {id: name} of apps that are not installed.
    `since`: from which day on there is a record of what was used. When that is not thirty days, nobody can say what was not used in that time."""
    limit = ((today or date.today()) - timedelta(days=DAYS)).isoformat()
    out: dict[str, dict[str, Any]] = {}
    taken: set[str] = set()

    def add(group: str, title: str, about: str, item: dict[str, Any], places: list[dict[str, Any]], why: str, *, tick: bool = False) -> None:
        places = [p["id"] for p in places if not p.get("lock") and p["id"] not in taken]
        if places:
            taken.update(places)
            row = {"item": item["id"], "name": item["name"], "kind": item["kind"], "desc": (item.get("desc") or "")[:160], "places": places, "why": why, "tick": tick, "kept": name_of(item) in kept}
            out.setdefault(group, {"id": group, "title": title, "about": about, "items": []})["items"].append(row)

    for item in items:
        here = [p for p in item["placements"] if p.get("project") not in old_projects or not p.get("project")]
        gone = [p for p in here if p["scope"] == "user" and p["apps"] and all(a["id"] in missing_apps for a in p["apps"])]
        real = {p["id"]: os.path.realpath(P.expand(p["path"])) for p in gone if p.get("path")}
        if gone and not any((q.get("link") and inside(P.expand(q["link"]), at) or i["kind"] == item["kind"] != "mcp" and q.get("path") and inside(os.path.realpath(P.expand(q["path"])), at)) and q["id"] != id_ and not all(a["id"] in missing_apps for a in q["apps"] or [{"id": ""}]) for id_, at in real.items() for i in items for q in i["placements"]):          # an app that is here still uses it through a link
            app = missing_apps[gone[0]["apps"][0]["id"]]
            add(f"app:{app}", f"Left behind by {app}", f"{app} is not installed any more, and no other app reads these.", item, gone, f"Only {app} used it", tick=True)
        broken = [p for p in here if p["status"] == "broken"]
        if broken and item["kind"] in ("brew", "node", "python", "tool") and not all(p.get("link") for p in broken):
            add("dead-tools", "Tools that can’t start", "Try Fix it first: most of these work again once they are installed again.", item, broken, broken[0].get("problem") or "It does not start")
        elif broken and item["kind"] != "mcp" and not all(p.get("link") for p in broken):
            add("broken-items", "Things that don’t work", "Something is wrong with them, but they are more than a link. Open one to see what, before you decide.", item, broken, broken[0].get("problem") or "It does not work")
        elif broken and item["kind"] != "mcp":
            add("broken", "Links that lead nowhere", "They point to folders or programs that no longer exist, so removing them changes nothing.", item, broken, broken[0].get("problem") or "The original is gone", tick=True)
        elif broken:
            add("dead-servers", "Servers that can’t start", f"The program each one runs is not on this {system.COMPUTER}.", item, broken, broken[0].get("problem") or "Its program is missing")
    for item in items:
        if item["bundle"] or item["kind"] not in ("skill", "mcp", "agent", "plugin") or not item.get("tracked"):
            continue
        last = (item.get("used") or {}).get("last")
        if last and last >= limit:
            continue
        # Something added a week ago has not had its thirty days yet.
        here = [p for p in item["placements"] if p["scope"] == "user" and p["status"] in ("ok", "off")]
        if not here or any((p.get("added") or "") >= limit for p in here) or not last and since != "" and (not since or since > limit):
            continue
        cost = (item.get("cost") or {}).get("always") or 0
        why = (f"Last used {last}" if last else "No use on record") + (f", takes about {cost:,} tokens of every conversation" if cost else "")
        source = item.get("source")
        if item["kind"] == "skill" and source:
            add(f"skill:{source}", f"Unused skills from {source}", "", item, here, why)
        else:
            what = {"skill": "skills", "mcp": "servers", "agent": "agents", "plugin": "plugins"}[item["kind"]]
            add(f"idle:{item['kind']}", f"Unused {what}", "", item, here, why)
    on = {item.get("runs_on") for item in items}                 # Homebrew does not know about tools of npm and pipx, or about servers
    for item in items:
        if item["kind"] == "brew" and item.get("on_request") is False and not item.get("held") and not item.get("needed_by") and not item.get("usedBy") and item["name"] not in on:
            add("brew-extra", "Homebrew packages nothing needs any more", "Homebrew brought these in for another package that has since gone.", item, item["placements"], "Nothing else needs it", tick=True)
    half_year = ((today or date.today()) - timedelta(days=180)).isoformat()
    for item in items:
        if item["kind"] == "macapp" and item.get("opened") and item["opened"] < half_year and (item.get("mine") or system.LINUX) and (item.get("added") or "") < half_year:
            size = f", takes {item['size'] / 1e9:.1f} GB" if (item.get("size") or 0) > 1e8 else ""
            add("apps", "Apps you have not opened for half a year" if system.LINUX else "Mac apps you have not opened for half a year",
                "Ubuntu keeps the date for apps you used often. Undo installs an app again." if system.LINUX else "macOS keeps the date each app was last opened. Removing one moves it to the backup folder, so it can come back. Apps that came with Homebrew are uninstalled instead, and Undo installs them again.", item, item["placements"], f"Last opened {item['opened']}{size}")
    small = [g for g in out.values() if g["id"].startswith("skill:") and len(g["items"]) < 3]
    for group in small:                                         # one or two skills from a source do not need a page of their own
        del out[group["id"]]
        into = out.setdefault("idle:skill", {"id": "idle:skill", "title": "Unused skills", "about": "", "items": []})
        into["items"] += group["items"]
    unused = "Claude Code and Codex have not used these in the last 30 days. Other apps keep no record, so think about whether you use them there."
    rank = {"app": 0, "broken": 1, "broken-items": 2, "dead-tools": 2, "dead-servers": 2, "brew-extra": 3, "skill": 4, "idle": 5, "apps": 6}
    for group in out.values():
        group["about"] = group["about"] or unused
        group["items"].sort(key=lambda r: r["name"].lower())
    return sorted(out.values(), key=lambda g: (rank[g["id"].split(":")[0]], -len(g["items"])))
