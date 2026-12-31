"""Requests in plain words. The words are turned into one of a few things the panel can already do; anything that changes the Mac
comes back as a request for the normal preview, which still has to be approved.

Common wordings are understood directly. For the rest, Apple's language model on this Mac fills in the same small form. It needs
no key and sends nothing anywhere, and its answer can only pick from the choices below.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import subprocess
from typing import Any

from . import system
from .apps import APPS
from .checkup import helper

ACTIONS = ("show", "remove", "update", "turn off", "turn on", "copy to app", "install", "test", "undo")
KINDS = {"any": (), "skill": ("skill",), "server": ("mcp",), "plugin": ("plugin",), "agent": ("agent", "command"), "rule": ("rule", "hook"), "extension": ("extension",),
         "connector": ("connector",), "tool": ("brew", "apt", "node", "python", "tool"), "mac app": ("macapp",)}
FILTERS = ("none", "unused", "not working", "has an update", "unsafe", "different copies", "takes up space")
NAMES = {"claude-code": ("claude code",), "claude-desktop": ("claude desktop", "claude app"), "codex": ("codex", "chatgpt", "chat gpt"), "cursor": ("grok build", "cursor"), "grok": ("grok cli", "grok"),
         "antigravity": ("antigravity",), "vscode": ("vs code", "vscode", "visual studio code", "copilot"), "opencode": ("opencode", "open code"), "gemini-cli": ("gemini cli", "gemini"),
         "kiro": ("kiro",), "factory": ("factory", "droid"), "codestudio": ("codestudio", "code studio"), "perplexity": ("perplexity",), "buzz": ("buzz",), "xcode": ("xcode",)}
_VERBS = (
    ("undo", r"undo|take (that|it) back|revert"), ("turn off", r"(turn|switch) off|disable|deactivate"), ("turn on", r"(turn|switch) on|enable|activate"),
    ("remove", r"remove|delete|uninstall|get rid of|throw (out|away)|clean up|clear out|ditch|kill|drop|wipe|purge"), ("update", r"update|upgrade|bring up to date"),
    ("copy to app", r"copy|deploy|share|make(?= .+\b(work|available)\b.+\b(in|on|for)\b)|also (add|put|use)|(add|put|use)(?= .+\b(in|to|into|on)\b)"), ("install", r"install|add|download|get me|get"),
    ("test", r"test|check (if|whether|that)"), ("show", r"show( me)?|list|find|open|see|(what|where|who)(['’]?s)?|which|how many|do i have|is there"),
)
_KIND_WORDS = (("server", r"mcp servers?|mcps?|servers?"), ("skill", r"skills?"), ("plugin", r"plug-?ins?"), ("agent", r"(sub-?)?agents?|slash commands?|commands?"), ("rule", r"rules?|hooks?"),
               ("extension", r"(editor )?extensions?"), ("connector", r"connectors?"), ("mac app", r"mac apps?|applications?|programs?"), ("tool", r"(command[- ]line |developer |dev )?tools?|packages?|clis?"))
_FILTER_WORDS = (("unused", r"((that )?(i|we) )?(have ?n[o'’]t|do ?n[o'’]t|never|not|haven’t|don’t)( been)? (ever )?used?|unused|not used|never used|not using|don['’]?t use"),
                 ("not working", r"(that )?(is|are)?\s*(not|isn['’]t|aren['’]t|don['’]t|doesn['’]t) work(ing)?|broken|failing|dead"),
                 ("has an update", r"out ?of ?date|outdated|old versions?|(needs?|with|have|has) (an |to be )?updat(es?|ing|ed)|can be updated|to update|newer versions?"),
                 ("unsafe", r"unsafe|insecure|risky|(with )?exposed( keys?)?|not safe|security( wise| problems?| risks?| issues?)?|worried about|keys? in plain text|leak(ed|ing)?"), ("different copies", r"mismatched|different (copies|versions)|(copies|versions) that differ|duplicates?"),
                 ("takes up space", r"(eat(ing|s)?|tak(e|es|ing)|us(e|es|ing)|fill(s|ing)?)( up)? (my |the |most |a lot of )*(space|conversations?|context|tokens?|memory)|(biggest|largest|heaviest)"))
_FILLER = r"(?<![\w-])(please|anything|something|old|older|leftovers?|one|ones|know|about|works?|working|properly|well|as|make|available|should|love|'d|’d|i'd|i’d|those|these|also|too|really|other|security|wise|wrong|can|could|would|you|i|my|me|the|a|an|all|every|everything|every single|of|any|that|are|is|in|on|from|for|to|into|with|this|mac|computer|stuff|things?|it|them|do|does|did|have|has|got|and|now|just|want|wanna|need|like|use|uses|using|used|by|there|installed|same|both|what['’]?s|what|which|where|who|how many|give|tell|apps?|so|be)(?![\w-])"


def _strip(text: str, pattern: str) -> tuple[str, bool]:
    new = re.sub(rf"(?<![\w-])(?:{pattern})(?![\w-])", " ", text, count=1)
    return new, new != text


_plain = lambda s: re.sub(r"[\s_.-]+", "", s.lower())  # noqa: E731


def rules(text: str, items: list[dict[str, Any]] | None = None) -> dict[str, str] | None:
    """The form filled in from common wordings, or None when what is left over does not make sense by itself.

    `items` is what is here: a word that means nothing by itself still counts when something goes by that name."""
    rest = " " + re.sub(r"[?!.,;\"“”]+(?=\s|$)|(?<=\s)[\"“”]", " ", text.lower()) + " "
    out = {"action": "", "kind": "any", "filter": "none", "app": "none", "name": ""}
    spans = [(m.start(), -len(m.group(0)), name, p) for name, p in _VERBS if (m := re.search(rf"(?<![\w-])(?:{p})(?![\w-])", rest))]
    for name, pattern in _FILTER_WORDS:
        rest, hit = _strip(rest, pattern)
        if hit:
            out["filter"] = name
            break
    if spans:
        _, _, out["action"], pattern = min(spans)
        rest, _ = _strip(rest, pattern)
    for app, words in NAMES.items():
        for word in words:
            new, hit = _strip(rest, rf"(?:from|in|to|into|on|for|with|of|by|does|do)?\s*{re.escape(word)}")
            if hit:
                rest, out["app"] = new, app
                break
        if out["app"] != "none":
            break
    for name, pattern in _KIND_WORDS:
        rest, hit = _strip(rest, pattern)
        if hit:
            out["kind"] = name
            break
    said = re.sub(r"\s+", " ", rest).strip(" -'’:")
    out["name"] = re.sub(r"\s+", " ", re.sub(_FILLER, " ", rest)).strip(" -'’:")
    if items and out["filter"] == "none":
        said = re.sub(r"\s+(?:please|pls|thanks|thank you|now|for me)$|^(?:please|can you|could you)\s+", "", re.sub(r"\s+(?:please|pls|thanks|thank you|now|for me)$", "", said))
        names = {_plain(i["name"]) for i in items if not KINDS[out["kind"]] or i["kind"] in KINDS[out["kind"]]} - {""}
        whole = next((said[m.end():] for m in re.finditer(r"^|\s+", said) if _plain(said[m.end():]) in names), "")          # the longest ending that is a name, so “the work” finds “work”
        if whole and re.sub(_FILLER, " ", " " + said[:len(said) - len(whole)] + " ").strip(" -'’:"):          # a word before it that means something belongs to the name: “staging db” is not “db”
            whole = ""
        if whole and _plain(out["name"]) not in names:
            out["name"] = whole
    if not out["action"]:
        out["action"] = "show" if out["filter"] != "none" or out["kind"] != "any" or out["app"] != "none" or out["name"] else ""
    if out["filter"] == "has an update" and out["action"] == "show" and re.match(r"\s*update", text.lower()):
        out["action"] = "update"
    return out if out["action"] else None


def model(text: str) -> dict[str, str] | None:
    program = helper()
    if not program:
        return None
    apps = {a.name: a.id for a in APPS}
    help_text = ("Fill in the form for a request about software on a Mac. The person manages AI skills, MCP servers, plugins and command-line tools. Use 'show' for questions. "
                 "Use 'none' or 'any' when the request does not say. 'copy to app' means making something that is already there available in another AI app. "
                 "'name' is only the name of one specific thing, such as context7, without words like skill or server. Leave it empty when the request is about a group.")
    asked = {"text": text, "help": help_text, "action": list(ACTIONS), "kind": list(KINDS), "filter": list(FILTERS), "app": ["none", *apps]}
    try:
        done = subprocess.run([program, "--understand"], input=json.dumps(asked), capture_output=True, text=True, timeout=30)
        form = json.loads(done.stdout or "{}")
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    if form.get("action") not in ACTIONS or form.get("kind") not in KINDS or form.get("filter") not in FILTERS:
        return None
    name = str(form.get("name") or "").strip()
    # It fills in things nobody said. A name, type or app only counts when the request has a word for it.
    name = "" if name.lower() not in text.lower() or name.lower() in ("none", "any", "all") else re.sub(r"\s+", " ", re.sub(_FILLER, " ", name.lower())).strip(" -")
    said = rules(text) or {"kind": "any", "app": "none"}
    return {"action": form["action"], "kind": said["kind"], "filter": form["filter"], "app": said["app"], "name": name}


def _named(name: str, items: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    """Items that go by this name, and whether that is certain."""
    plain = _plain
    want = plain(name)
    exact = [i for i in items if plain(i["name"]) == want or plain(i.get("ref") or "") == want]
    if exact:
        return exact, True
    part = [i for i in items if want and len(want) > 2 and want in plain(i["name"])]
    if part:
        return part, len({i["name"].lower() for i in part}) == 1
    close = difflib.get_close_matches(want, {plain(i["name"]) for i in items}, 5, 0.75)
    return [i for i in items if plain(i["name"]) in close], False


def answer(text: str, data: dict[str, Any], activity: list[dict[str, Any]], *, use_model: bool = True) -> dict[str, Any]:
    """`data` is what the page has. The reply holds a sentence, the items it is about, and for a change the request to preview."""
    text = re.sub(r"\s+", " ", text).strip()[:300]
    if not text:
        return {"said": "Type what you want to know or do.", "items": []}
    items = data["items"]
    form, how = rules(text, items), "words"
    unsure = not form or (form["name"] and form["action"] != "install" and not _named(form["name"], items)[0])
    if unsure and use_model and (guess := model(text)):
        if guess["name"] and not _named(guess["name"], items)[0] and (guess["filter"] != "none" or guess["app"] != "none"):
            guess["name"] = ""
        form, how = guess, "model"
    if not form or (form["action"] == "show" and form["kind"] == "any" and form["filter"] == form["app"] == "none" and not form["name"]):
        return {"said": "I didn’t understand that. Try “what uses context7?” or “remove unused skills”.", "items": [], "how": how}
    return {**_resolve(form, text, data, activity), "how": how, "form": form}


def _resolve(form: dict[str, str], text: str, data: dict[str, Any], activity: list[dict[str, Any]]) -> dict[str, Any]:
    action, app = form["action"], form["app"] if form["app"] != "none" else None
    app_name = next((a["name"] for a in data["apps"] if a["id"] == app), "")
    if action == "undo":
        about = [w for w in re.split(r"\s+", " ".join(w for w in (form["name"], form["kind"] if form["kind"] != "any" else "", app_name) if w).lower()) if w and not re.fullmatch(_LATEST, w)]
        able = [e for e in activity if e.get("canUndo")]
        if about:                                          # one that was named has to be that one, not just the latest
            hits = [e for e in able if all(re.search(rf"(?<![\w-]){re.escape(w)}(?![\w-])", " ".join([e["title"], *(e.get("steps") or [])]).lower()) for w in about)]
            if len(hits) != 1:
                return {"said": f"{'More than one change' if hits else 'No change'} that can be undone mentions “{' '.join(about)}”. Open Activity and undo it there.", "items": [], "go": "activity"}
            return {"said": f"The change that can be undone is “{hits[0]['title']}”.", "items": [], "plan": {"action": "undo", "id": hits[0]["id"]}, "verb": "Undo"}
        last = next(iter(able), None)
        return {"said": f"The last change that can be undone is “{last['title']}”.", "items": [], "plan": {"action": "undo", "id": last["id"]}, "verb": "Undo"} if last else {"said": "There is nothing to undo.", "items": []}
    if action == "install":
        return _install(form, text)
    old = {p["path"] for p in data["projects"] if p["archived"] or p.get("older")}
    here = lambda i: [p for p in i["placements"] if p.get("project") not in old or not p.get("project")]  # noqa: E731
    pool = [i for i in data["items"] if (not KINDS[form["kind"]] or i["kind"] in KINDS[form["kind"]]) and here(i)]
    certain = True
    if form["name"]:
        pool, certain = _named(form["name"], pool)
        if not pool and form["kind"] != "any":
            pool, exact = _named(form["name"], [i for i in data["items"] if here(i)])
            certain = exact and action == "show"          # another kind of thing than was asked for is only a suggestion
        if not pool:
            return {"said": f"Nothing here is called “{form['name']}”.", "items": [], "go": "search", "text": form["name"]}
    fits = _COPY.get(form["filter"], lambda p: True)          # what is said about a copy holds for that copy, not for its good twin in another app
    unused = {i: {p for g in data["cleanup"] if g["id"].startswith(("idle:", "skill:", "apps")) for r in g["items"] if r["item"] == i and (action == "show" or not r.get("kept")) for p in r["places"]} for i in {i["id"] for i in pool}} if form["filter"] == "unused" else {}
    places = lambda i: [p for p in here(i) if fits(p) and (form["filter"] != "unused" or p["id"] in unused[i["id"]]) and (action == "copy to app" or not app or any(a["id"] == app for a in p["apps"]))]  # noqa: E731
    pool = [i for i in pool if places(i) and _passes(i, form["filter"], data)]
    if not form["name"] and action in ("show", "remove", "update", "turn off", "turn on") and form["kind"] != "tool":
        own = [i for i in pool if not i["bundle"] and i.get("on_request") is not False]
        pool = own if own or action != "show" else pool
    if form["filter"] == "takes up space":
        pool = sorted(pool, key=lambda i: -(i.get("cost") or {}).get("always", 0))[:25]
    if action == "update":
        pool = [i for i in pool if any(p.get("update") and not p["update"]["blocked"] for p in places(i))] or ([] if not form["name"] else pool)
    what = _describe(form, app_name, len(pool))
    if not pool and action == "update":
        return {"said": "Nothing in that list has an update on record. Press Check for updates to look again.", "items": [], "go": "updates"}
    if not pool:
        return {"said": f"There are {what}." if not form["name"] else f"Nothing matches: {what}.", "items": []}
    rows = [{"item": i["id"], "note": _where(i, places(i), data)} for i in pool[:200]]
    if action == "show":
        return {"said": _sentence(form, pool, places, data) if form["name"] and certain else f"Found {what}.", "items": rows}
    if not certain:
        return {"said": f"Which one did you mean? Nothing is called exactly “{form['name']}”.", "items": rows}
    if action == "test":
        able = [p for i in pool for p in places(i) if p.get("mcp") and p.get("enabled", True)]
        ready = [p["id"] for p in able if not p.get("project")]          # starting or calling a project's own server is something to decide for each one
        left = len(able) - len(ready)
        note = f"{left} {'belongs' if left == 1 else 'belong'} to a project and {'is' if left == 1 else 'are'} left out, because testing starts code from that project or calls an address it gives. Open {'it' if left == 1 else 'one'} and press Test if you trust it." if left else ""
        if not ready:
            return {"said": note[0].upper() + note[1:] if note else "Only servers can be tested.", "items": rows}
        return {"said": f"Test {len(ready)} {'server' if len(ready) == 1 else 'servers'}. {note}".strip() if left or len(ready) != len(pool) else f"Test {what}.", "items": rows, "test": ready}
    if action == "remove":
        if not form["name"] and form["filter"] == "none" and not app:
            return {"said": "That is a lot to remove at once. Say which ones, for example “remove unused skills”.", "items": []}
        # Only what the app has in its own folders or settings goes: what it borrows from another app stays there.
        ids, going, rows = [], [], []
        for i in pool:
            mine = [p["id"] for p in places(i) if not p.get("lock") and p["scope"] == "user" and (not app or any(a["id"] == app and a["how"] == "own" for a in p["apps"]))]
            if mine:
                ids, going = ids + mine, [*going, i]
                stays = _apps([p for p in here(i) if p["id"] not in mine], data)
                rows.append({"item": i["id"], "note": f"Stays in {', '.join(stays)}" if stays else "Not kept anywhere else"})
        left = len(pool) - len(going)
        if going and left:
            what = f"{_describe(form, app_name, len(going))}. {left} more {'stays' if left == 1 else 'stay'}, because {'it is' if left == 1 else 'they are'} protected or not in a place this removes from"
        rows = rows or [{"item": i["id"], "note": _where(i, places(i), data)} for i in pool[:200]]
        return _change(f"Remove {what}.", rows[:200], {"action": "remove", "ids": ids}, "Remove", ids, pool)
    if action == "update":
        ids = [p["id"] for i in pool for p in places(i) if p.get("update") and not p["update"]["blocked"]]
        return _change(f"Update {len(ids)} item{'s' if len(ids) != 1 else ''}.", rows, {"action": "update", "ids": ids}, "Update", ids, pool,
                       none="Nothing in that list has an update on record. Press Check for updates to look again.")
    if action in ("turn off", "turn on"):
        on = action == "turn on"
        both = [(i, p) for i in pool for p in places(i) if p.get("toggle") and p.get("enabled", True) != on]
        ready = [p for _, p in both]
        if len(ready) != 1:
            return {"said": f"There {'is nothing' if not ready else 'is more than one place'} to {action} for that. Open it and use the button next to the right place." if ready else f"Nothing there can be {'turned on' if on else 'turned off'}, or it already is.", "items": rows}
        return _change(f"{action.capitalize()} {both[0][0]['name']}{f' in {names[0]}' if (names := _apps(ready, data)) else ''}.", [{"item": both[0][0]["id"], "note": _where(both[0][0], ready, data)}], {"action": "toggle", "id": ready[0]["id"], "on": on}, "Turn on" if on else "Turn off", ready, pool)
    own = [i for i in pool if not i["bundle"] and i["kind"] in ("skill", "mcp", "extension")]
    pool = own or pool
    rows = [{"item": i["id"], "note": _where(i, places(i), data)} for i in pool]
    usable = [p for i in pool for p in places(i) if i["kind"] in ("skill", "mcp", "extension") and p["status"] in ("ok", "off")]
    differ = pool and (len({p.get("stamp") for p in usable}) > 1 if pool[0]["kind"] == "mcp" else pool[0].get("variants", 0) > 1 and len({os.path.realpath(p["path"]) for p in usable}) > 1)
    if len(pool) == 1 and app and differ:
        return {"said": f"There are different copies of {pool[0]['name']}. Open it and choose the one that should go to {app_name}.", "items": rows}
    source = next((p for i in pool for p in sorted(places(i), key=lambda p: (bool(p.get("link")), p["scope"] == "project")) if i["kind"] in ("skill", "mcp", "extension") and p["status"] in ("ok", "off")), None)
    if len(pool) != 1 or not source or not app:
        return {"said": "Say one skill or server, and which app it should go to.", "items": rows}
    return _change(f"Make {pool[0]['name']} available in {app_name}.", rows, {"action": "deploy", "id": source["id"], "targets": [{"app": app}]}, "Deploy", [source], pool)


def _change(said: str, rows: list[Any], plan: dict[str, Any], verb: str, ids: list[Any], pool: list[dict[str, Any]], *, none: str = "") -> dict[str, Any]:
    if not ids:
        why = next((p["lock"] for i in pool for p in i["placements"] if p.get("lock")), None)
        return {"said": none or f"None of these can be changed here{f': {why}' if why else ''}.", "items": rows}
    if len(ids) > 200:
        return {"said": "That is more than 200 at once. Make it narrower, for example one app or one type.", "items": rows}
    return {"said": said + " Check the steps before anything changes.", "items": rows, "plan": plan, "verb": verb}


_LATEST = r"the|my|last|latest|previous|recent|most|changes?|changed|actions?|steps?|did|done|was"
_COPY: dict[str, Any] = {"not working": lambda p: p["status"] == "broken" or (p.get("test") or {}).get("state") == "failed", "has an update": lambda p: bool(p.get("update")), "unsafe": lambda p: bool(p.get("risks"))}


def _passes(item: dict[str, Any], what: str, data: dict[str, Any]) -> bool:
    """What is asked about an item as a whole. The rest is asked about each copy."""
    if what == "unused":
        return True                                          # each copy was looked up on the Clean up page
    return item.get("variants", 0) > 1 if what == "different copies" else bool((item.get("cost") or {}).get("always")) if what == "takes up space" else True


def _install(form: dict[str, str], text: str) -> dict[str, Any]:
    source = re.search(r"https://\S+|(?<![\w/~.-])[A-Za-z0-9][\w.-]*/[\w.-]+(?![\w/])|~/\S+", text)
    managers = {**({"apt": "apt", "apt-get": "apt", "snap": "snap", "flatpak": "flatpak", "flathub": "flatpak"} if system.LINUX else {}), "homebrew": "brew", "brew": "brew", "npm": "npm", "pnpm": "pnpm", "bun": "bun", "uv": "uv", "pipx": "pipx", "pip": "uv", "cargo": "cargo"}
    manager = next((m for word, m in managers.items() if re.search(rf"\b(with|using|from|via)\s+{word}\b", text.lower())), None)
    if source and form["kind"] in ("any", "skill") and not manager:
        return {"said": f"Look up the skills in {source.group(0)}.", "items": [], "fetch": source.group(0).rstrip(".,")}
    plugin = re.search(r"\b[\w.-]+@[\w.-]+\b", text)
    if plugin and form["kind"] == "plugin":
        return {"said": f"Install the plugin {plugin.group(0)} in Claude Code. Check the steps before anything changes.", "items": [], "plan": {"action": "install_plugin", "app": "claude-code", "name": plugin.group(0)}, "verb": "Install"}
    if form["kind"] == "server":
        return {"said": "Fill in the server’s details.", "items": [], "open": "server"}
    name = re.sub(r"\b(homebrew|brew|pnpm|npm|bun|uv|pipx|pip|cargo" + (r"|apt-get|apt|snap|flatpak|flathub" if system.LINUX else "") + r")\b", " ", form["name"]).strip()
    if name and " " not in name:
        first = manager or ("apt" if system.LINUX else "brew")
        return {"said": f"Install {name} with {'Homebrew' if first == 'brew' else first}. Check that it is the right one before you go on.", "items": [], "plan": {"action": "install_package", "manager": first, "name": name}, "verb": "Install"}
    return {"said": "Choose what to install.", "items": [], "open": "install"}


def _describe(form: dict[str, str], app: str, count: int) -> str:
    one, many = {"any": ("item", "items"), "server": ("MCP server", "MCP servers"), "agent": ("agent or command", "agents and commands"), "rule": ("rule or hook", "rules and hooks"), "mac app": ("app", "apps") if system.LINUX else ("Mac app", "Mac apps")}.get(form["kind"], (form["kind"], form["kind"] + "s"))
    how = {"none": "", "unused": " not used in the last 30 days", "not working": " that does not work" if count == 1 else " that do not work", "has an update": " with an update", "unsafe": " with something to look at", "different copies": " whose copies differ", "takes up space": " that take the most space in every conversation"}[form["filter"]]
    return f"{count} {one if count == 1 else many}" + (f" called “{form['name']}”" if form["name"] else "") + how + (f" in {app}" if app and form["action"] != "copy to app" else "")


def _apps(places: list[dict[str, Any]], data: dict[str, Any]) -> list[str]:
    have = {a["id"] for p in places for a in p["apps"]}
    return [a["name"] for a in data["apps"] if a["id"] in have and a["installed"]]


def _where(item: dict[str, Any], places: list[dict[str, Any]], data: dict[str, Any]) -> str:
    apps = _apps(places, data)
    users = [u["name"] for u in item.get("usedBy") or []] + (item.get("needed_by") or [])
    projects = {p["project"] for p in places if p.get("project")}
    return "; ".join(x for x in (f"used by {', '.join(apps)}" if apps else "", f"needed by {', '.join(users[:5])}" if users else "", f"in {len(projects)} project{'s' if len(projects) != 1 else ''}" if projects else "") if x) or item.get("via") or ""


def _sentence(form: dict[str, str], pool: list[dict[str, Any]], places: Any, data: dict[str, Any]) -> str:
    parts = []
    for item in pool[:4]:
        kind = {"mcp": "server", "brew": "Homebrew package", "node": "package", "python": "Python tool", "tool": "command", "macapp": "app" if system.LINUX else "Mac app", "apt": "Ubuntu package"}.get(item["kind"], item["kind"])
        parts.append(f"{item['name']} ({kind}{' from ' + item['bundle']['name'] if item['bundle'] else ''}): {_where(item, places(item), data) or 'nothing uses it'}.")
    return " ".join(parts)
