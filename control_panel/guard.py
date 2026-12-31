"""Which items the panel refuses to change: the panel's own rules with yours on top, or on a Mac with an inventory the policies of that."""

from __future__ import annotations

import json
from pathlib import Path
import re
import threading
from typing import Any

from inventory.schema import apply_policies, load_policies, make_item

from . import system
from .paths import BASE, P

CATALOG = BASE / "inventory/catalog"
SAYS = ("protect", "project_folders", "older_folders")
LOCKED = {
    "PINNED_GUARDRAIL": f"Protected in {system.RULES} ({system.RULES_FILE})",
    "IT_MSP": "Managed by your IT provider",
}
_lock = threading.Lock()
_cache: dict[str, Any] = {}


def own_rules() -> Path:
    """Where the rules somebody adds are kept. An update of the panel brings new program files, so they can't be among those."""
    return P.expand(".config/control-panel/rules.json")


def _read(file: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """The rules in a file, and what it says to the panel itself: names to protect, and where projects are."""
    rules, more = load_policies(file), json.loads(file.read_text(encoding="utf-8")).get("control_panel")
    if more is None:                                      # a list from before it could say that: the names it protects wherever they turn up
        more = {"protect": sorted({m[1] for rule in rules["patterns"] if rule.get("update_policy") == "PINNED_GUARDRAIL" for p in rule.get("patterns") or [rule.get("pattern")] if (m := re.fullmatch(r"\*([a-z]{4,})\*", str(p)))})}
    if not isinstance(more, dict) or any(not isinstance(more.get(k, []), list) or not all(isinstance(w, str) and w.strip() for w in more.get(k, [])) for k in SAYS):
        raise ValueError("control_panel has to hold lists of words")
    return rules, more


def _rules() -> tuple[dict[str, Any], dict[str, tuple[str, ...]]]:
    if system.PERSONAL:
        rules, more = _read(BASE / "inventory/policies.json")
    else:
        rules, more = _read(Path(__file__).with_name("ubuntu_rules.json" if system.LINUX else "mac_rules.json"))
    said = {k: list(more.get(k, [])) for k in SAYS}
    for file in (*((BASE / "control_panel/ubuntu_rules.json",) if system.LINUX else ()), own_rules()):          # the first is where they had to be added before
        if file.is_file():
            try:
                own, more = _read(file)
                rules = _with(rules, own["exact"])
                for k in SAYS:
                    said[k] += more.get(k, [])
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
                raise ValueError(f"Your rules in {P.tilde(file)} can't be read, so nothing is changed until that is fixed") from error
    return rules, {k: tuple(dict.fromkeys(words)) for k, words in said.items()}


def _with(rules: dict[str, Any], more: dict[str, Any]) -> dict[str, Any]:
    """Rules with more exact ones over them. "Never" stays never, whichever of the two says it."""
    exact = dict(rules["exact"])
    for key, rule in more.items():
        exact[key] = {**rule, **{k: "never" for k in ("install", "update") if "never" in (rule.get(k), (exact.get(key) or {}).get(k))}}
    return {**rules, "exact": exact}


def _load() -> dict[str, Any]:
    with _lock:
        if not _cache:
            rules, said = _rules()
            known: dict[str, dict[str, Any]] = {}
            for domain in ("01_homebrew", "03_clis_and_runtimes", "04_packages_js_py", "05_editors_ai_mcp_skills") if system.PERSONAL else ():
                try:
                    data = json.loads(Path(CATALOG / f"{domain}.json").read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                known.update({item["id"]: item for item in data.get("items", [])})
            _cache.update(policies=rules, known=known, said=said)
        return _cache


def reload() -> None:
    with _lock:
        _cache.clear()


def policy(inventory_id: str, name: str, category: str, path: str | None, extra: dict[str, Any] | None = None) -> str:
    data = _load()
    item = make_item(inventory_id, name, category, "control-panel", path=path, extra=extra)
    return apply_policies(item, data["policies"], data["known"].get(inventory_id))["update_policy"]


_IDS = {"brew": "brew-formula", "cask": "brew-cask", "npm": "npm-global", "pnpm": "pnpm-global", "bun": "bun-global", "uv": "uv-tool", "pipx": "pipx", "cargo": "cargo-crate", "dotnet": "dotnet-tool", "apt": "apt", "snap": "snap", "flatpak": "flatpak"}


def _bare(manager: str, name: str) -> str:
    return name.rsplit("/", 1)[-1] if manager in ("brew", "cask") else name


def never(manager: str, name: str) -> str | None:
    """Why the rules say not to install this. A protected thing that belongs on this computer may always come back."""
    bare = _bare(manager, name)
    inventory_id = f"{_IDS[manager]}:{bare}"
    rule = policy(inventory_id, bare, "package", None)
    if rule == "PAID_PORTAL":
        return f"{_capital(system.RULES)} say that it is paid software, which you get from its maker ({system.RULES_FILE})"
    if (_load()["policies"]["exact"].get(inventory_id) or {}).get("install") == "never" or rule == "PINNED_GUARDRAIL" and inventory_id not in _load()["known"]:
        return f"{_capital(system.RULES)} say never to install it ({system.RULES_FILE})"
    return LOCKED["IT_MSP"] if rule == "IT_MSP" else None


STRICT = ("SAFE_AUTO", "UNCLASSIFIED", "SKIP_IF_RUNNING", "MANUAL_VENDOR", "USER_CHOICE", "READ_ONLY_AUDIT", "NEEDS_USER_SUDO", "PAID_PORTAL", "PINNED_GUARDRAIL", "IT_MSP")


def strictest(*policies: str) -> str:
    """For something that goes by two names in the rules, such as an app and the Homebrew cask it came with."""
    return max(policies, key=lambda p: STRICT.index(p) if p in STRICT else 0)


def has_rule(inventory_id: str) -> bool:
    return inventory_id in _load()["policies"]["exact"]


def first_rule(ids: list[str]) -> str | None:
    """Of several names of one thing, the one with the strictest rule. None when there is no rule for any of them."""
    exact = _load()["policies"]["exact"]
    rank = lambda i: (exact[i].get("update_policy") in LOCKED, exact[i].get("update") == "never", STRICT.index(p) if (p := exact[i].get("update_policy")) in STRICT else 0)  # noqa: E731
    return max((i for i in ids if i in exact), key=rank, default=None)


def named(kind: str, name: str) -> str | None:
    """Why a rule for exactly this skill or server protects it. The rule can name one app, and it then counts for every copy: better one too many."""
    return next((LOCKED[rule["update_policy"]] for key, rule in _load()["policies"]["exact"].items() if rule.get("update_policy") in LOCKED and key.startswith(f"{kind}:") and key.lower().endswith(f":{name.lower()}")), None)


def look_only(inventory_id: str) -> str | None:
    """Why the rules say to only show this one."""
    return f"{_capital(system.RULES)} say to only look at its version" if (_load()["policies"]["exact"].get(inventory_id) or {}).get("update") == "never" else None


def method(manager: str, name: str) -> str | None:
    """How the rules say to update it, when there is a rule for exactly this one."""
    rule = _load()["policies"]["exact"].get(f"{_IDS.get(manager)}:{_bare(manager, name)}") or {}
    return rule.get("update_method")


def lock_reason(*texts: str | None, policy_name: str | None = None) -> str | None:
    """Why this item can't be changed here, or None. What carries a protected name is always protected."""
    return f"{kept(word)} ({system.RULES_FILE})" if (word := protected(*texts)) else LOCKED.get(policy_name or "")


# ------------------------------------------------------------------ names that are protected wherever they turn up
def words() -> tuple[str, ...]:
    """In small letters. Most people have none; one can be added under "protect" in the rules."""
    return tuple(w.strip().lower() for w in _load()["said"]["protect"])


def protected(*texts: str | None) -> str | None:
    """The first protected name that is in one of these, as it is written in a sentence."""
    return next((_capital(w) for w in words() if any(w in (t or "").lower() for t in texts)), None)


def kept(name: str) -> str:
    return f"{name} is protected in {system.RULES}"


def by_name(lock: str | None) -> bool:
    """Whether something is locked because of its name, so that not even a copy of it is made or a switch turned."""
    return any((lock or "").startswith(kept(_capital(w))) for w in words())


def folders(which: str) -> tuple[str, ...]:
    """Folders in the home folder that the rules name: "project_folders" have projects in them, "older_folders" are only looked in when somebody asks."""
    return tuple(w.strip().strip("/") for w in _load()["said"][which])


def _capital(text: str) -> str:
    return text[0].upper() + text[1:]
