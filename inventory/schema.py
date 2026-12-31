"""Canonical schema, policy engine, merge/diff logic, validator, and Markdown renderer.

Pure Python 3.11+ standard library only.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import date, datetime, timezone
from difflib import SequenceMatcher
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
from typing import Any

from inventory import privacy, readonly
from inventory.privacy import SECRET_PATTERNS, scan_secrets  # noqa: F401 - collectors take them from here

VALID_POLICIES: tuple[str, ...] = (
    "SAFE_AUTO",
    "SKIP_IF_RUNNING",
    "NEEDS_USER_SUDO",
    "MANUAL_VENDOR",
    "PAID_PORTAL",
    "IT_MSP",
    "PINNED_GUARDRAIL",
    "USER_CHOICE",
    "READ_ONLY_AUDIT",
    "UNCLASSIFIED",
)
VALID_POLICY_SET: frozenset[str] = frozenset(VALID_POLICIES)

VALID_STATUSES: frozenset[str] = frozenset({"active", "absent"})

REQUIRED_FIELDS: tuple[str, ...] = (
    "id",
    "name",
    "category",
    "source",
    "version",
    "path",
    "update_policy",
    "update_method",
    "notes",
    "status",
    "first_seen",
    "last_seen",
    "absent_since",
    "extra",
)

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

def today_iso(today: str | None = None) -> str:
    """Return today's date as YYYY-MM-DD (or validate/return provided string)."""
    if today is not None:
        return today
    return date.today().isoformat()


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def make_item(
    id: str,
    name: str,
    category: str,
    source: str,
    version: str | None = None,
    path: str | None = None,
    update_policy: str = "UNCLASSIFIED",
    update_method: str | None = None,
    notes: str = "",
    extra: dict[str, Any] | None = None,
    today: str | None = None,
) -> dict[str, Any]:
    """Create a canonical inventory item dictionary."""
    d = today_iso(today)
    return {
        "id": str(id),
        "name": str(name),
        "category": str(category),
        "source": str(source),
        "version": str(version) if version is not None else None,
        "path": str(path) if path is not None else None,
        "update_policy": str(update_policy) if update_policy else "UNCLASSIFIED",
        "update_method": str(update_method) if update_method is not None else None,
        "notes": str(notes) if notes is not None else "",
        "status": "active",
        "first_seen": d,
        "last_seen": d,
        "absent_since": None,
        "extra": dict(extra) if isinstance(extra, dict) else {},
    }


def failed_read(prefix: str, path: str | Path, reason: object = "") -> list[dict[str, Any]]:
    """The same as `failed_probe` for a settings file that is there but can't be read right now, for example because its app is just writing it.

    A file that is not there is no failure: what it listed is gone."""
    file = Path(path)
    if not os.path.lexists(file):
        return []
    return [
        make_item(
            id=f"probe-error:{prefix.rstrip(':')}",
            name=f"{file.name} could not be read",
            category="probe-error",
            source="settings-file",
            update_policy="READ_ONLY_AUDIT",
            notes=f"{str(file).replace(str(Path.home()), '~')} could not be read" + (f" ({type(reason).__name__})" if isinstance(reason, BaseException) else ""),
            extra={"unobserved_prefix": prefix},
        )
    ]


def _somewhere(program: str) -> bool:
    """Whether a program is on this Mac, also when the PATH of this moment does not lead to it."""
    if os.path.isabs(program):
        return os.path.lexists(program)
    return shutil.which(program) is not None or any(os.path.lexists(os.path.join(os.path.expanduser(folder), program)) for folder in (*os.environ.get("PATH", "").split(":"), *readonly.BIN) if folder)


def failed_probe(prefix: str, cmd: list[str], reason: str | None = "") -> list[dict[str, Any]]:
    """Return what a collector should emit when the command listing its `prefix` items failed.

    That is one `probe-error:` item, which makes `merge_catalog` keep the `prefix` records as last
    seen. If the tool is not installed there is nothing to list, so it is an empty list and the
    records turn absent as usual.
    """
    if not _somewhere(cmd[0]):
        return []
    command = privacy.clean_command(" ".join([Path(cmd[0]).name, *cmd[1:]]))
    detail = ((reason or "").strip().splitlines() or ["timed out, exited with an error or gave unusable output"])[0]
    detail = privacy.clean_command(detail)
    if scan_secrets(detail) or privacy.HIDDEN in detail or re.search(r"(?i)picked up .*options|passw|token|secret|credential|api.?key|authoriz", detail):
        detail = "error text withheld"
    return [
        make_item(
            id=f"probe-error:{prefix.rstrip(':')}",
            name=f"{command} failed",
            category="probe-error",
            source=Path(cmd[0]).name,
            update_policy="READ_ONLY_AUDIT",
            notes=f"{command} failed: {detail[:200]}",
            extra={"unobserved_prefix": prefix},
        )
    ]


def load_policies(path: str | Path) -> dict[str, Any]:
    """Load policy rules from policies.json."""
    p = Path(path)
    with p.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Policies file must be a JSON object: {p}")
    exact = data.get("exact", {})
    patterns = data.get("patterns", [])
    if not isinstance(exact, dict) or not isinstance(patterns, list):
        raise ValueError(f"Policies file must contain 'exact' (dict) and 'patterns' (list): {p}")
    return {
        "schema_version": data.get("schema_version", 1),
        "exact": exact,
        "patterns": patterns,
    }


def _merge_notes(*parts: str | None) -> str:
    """Idempotently merge pipe-delimited notes without duplicating or clobbering curated text."""
    segments: list[str] = []
    for part in parts:
        if not part:
            continue
        for raw_seg in str(part).split(" | "):
            seg = raw_seg.strip()
            if not seg:
                continue
            if any(seg == existing or seg in existing for existing in segments):
                continue
            segments.append(seg)
    return " | ".join(segments)


def _extract_match_values(item: dict[str, Any], match_fields: list[str]) -> list[str]:
    values: list[str] = []
    extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
    for field in match_fields:
        if field == "bundle_id":
            val = extra.get("bundle_id")
        elif field.startswith("extra."):
            val = extra.get(field.split(".", 1)[1])
        else:
            val = item.get(field)
        if val is not None and str(val).strip():
            values.append(str(val))
    return values


def _rule_matches(item: dict[str, Any], rule: dict[str, Any]) -> bool:
    if rule.get("id_prefix"):
        prefixes = rule["id_prefix"]
        if isinstance(prefixes, str):
            prefixes = [prefixes]
        item_id_low = str(item.get("id", "")).lower()
        if not any(item_id_low.startswith(str(px).lower()) for px in prefixes):
            return False

    if rule.get("category"):
        cats = rule["category"]
        if isinstance(cats, str):
            cats = [cats]
        item_cat_low = str(item.get("category", "")).lower()
        if item_cat_low not in {str(c).lower() for c in cats}:
            return False

    if rule.get("source"):
        srcs = rule["source"]
        if isinstance(srcs, str):
            srcs = [srcs]
        item_src_low = str(item.get("source", "")).lower()
        if item_src_low not in {str(s).lower() for s in srcs}:
            return False

    patterns: list[str] = []
    if "pattern" in rule and rule["pattern"]:
        patterns.append(str(rule["pattern"]))
    if "patterns" in rule and isinstance(rule["patterns"], list):
        patterns.extend(str(p) for p in rule["patterns"] if p)
    if not patterns:
        return False

    match_fields = rule.get("match_fields") or ["id"]
    if isinstance(match_fields, str):
        match_fields = [match_fields]
    case_sensitive = bool(rule.get("case_sensitive", False))

    values = _extract_match_values(item, match_fields)
    if "id" in match_fields:                                 # a rule for the first one with an id counts for the second one too
        values.append(_TWIN.sub("", str(item.get("id"))))
    for val in values:
        v = val if case_sensitive else val.lower()
        for pat in patterns:
            p = pat if case_sensitive else pat.lower()
            if fnmatch.fnmatchcase(v, p):
                return True
    return False


_TWIN = re.compile(r"~[0-9a-f]{6}$")          # what a second thing with the same id gets behind it
_BY_ITSELF = ("SAFE_AUTO", "SKIP_IF_RUNNING")
# What says that something can go. Never kept from an earlier scan, because by now it can be in use.
LEFTOVER = ("orphaned", "archived_or_stray", "orphaned_or_archived", "stale_override", "stale_backup", "orphan_candidate", "orphan_launchd", "orphan_parent_app")


def apply_policies(
    item: dict[str, Any],
    policies: dict[str, Any],
    existing_item: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve update_policy, update_method, and notes for an item.

    Policy resolution order:
      1. Exact `id` override in `policies["exact"]`
      2. First matching fnmatch glob rule in `policies["patterns"]` (ordered list)
      3. Existing catalog item's curated policy (if valid and not "UNCLASSIFIED")
      4. Collector default policy (if valid and not "UNCLASSIFIED")
      5. "UNCLASSIFIED"

    Also merges policy `update_method` and non-empty `notes` without clobbering
    existing curated `notes`.
    """
    result = dict(item)
    result["extra"] = dict(item.get("extra") or {})

    item_id = str(result.get("id", ""))
    exact_map = policies.get("exact", {}) if isinstance(policies, dict) else {}
    pattern_rules = policies.get("patterns", []) if isinstance(policies, dict) else []

    exact_rule = exact_map.get(item_id, exact_map.get(_TWIN.sub("", item_id))) if isinstance(exact_map, dict) else None

    matched_policy_rule: dict[str, Any] | None = None
    matched_note_rules: list[dict[str, Any]] = []

    if isinstance(exact_rule, dict):
        if exact_rule.get("update_policy"):
            matched_policy_rule = exact_rule
        if exact_rule.get("notes") or "update_method" in exact_rule:
            matched_note_rules.append(exact_rule)

    for rule in pattern_rules:
        if not isinstance(rule, dict):
            continue
        if _rule_matches(result, rule):
            if matched_policy_rule is None and rule.get("update_policy"):
                matched_policy_rule = rule
            matched_note_rules.append(rule)

    # The collector looked, and this must not be changed by itself: no earlier answer and no rule for a whole family says otherwise.
    by_hand, was_by_hand = (bool(((i or {}).get("extra") or {}).get("by_hand")) for i in (result, existing_item))
    if by_hand:
        matched_note_rules = [r for r in matched_note_rules if r is exact_rule or r.get("update_policy") not in _BY_ITSELF]
        matched_policy_rule = matched_policy_rule if matched_policy_rule is exact_rule else next((r for r in matched_note_rules if r.get("update_policy")), None)
    if existing_item and (by_hand and existing_item.get("update_policy") in _BY_ITSELF or was_by_hand and not by_hand):
        existing_item = dict(existing_item, update_policy=None, update_method=None)
    elif existing_item and by_hand:
        existing_item = dict(existing_item, update_method=None)

    # A generated prune recommendation is valid only while the image is still unused and untagged.
    if (
        item_id.startswith("docker-image:")
        and existing_item
        and existing_item.get("update_method") == "docker image prune -f"
        and result.get("update_policy") != "SAFE_AUTO"
    ):
        existing_item = dict(existing_item, update_method=None)
        if existing_item.get("update_policy") == "SAFE_AUTO":
            existing_item["update_policy"] = None
        existing_item["notes"] = " | ".join(
            part for part in (existing_item.get("notes") or "").split(" | ")
            if not (part.startswith("Unused dangling image (") and "safe to prune with 'docker image prune -f'" in part)
        )

    existing_policy = (
        existing_item.get("update_policy")
        if isinstance(existing_item, dict)
        else None
    )
    collector_policy = result.get("update_policy")

    # Another list knows an installed app that uses this, so nothing may suggest to remove it.
    if result["extra"].get("in_use_by"):
        matched_note_rules = [r for r in matched_note_rules if r.get("update_policy") != "USER_CHOICE"]
        if matched_policy_rule is not exact_rule or (exact_rule or {}).get("update_policy") == "USER_CHOICE":
            matched_policy_rule = next((r for r in matched_note_rules if r.get("update_policy")), None)
        existing_policy = None if existing_policy == "USER_CHOICE" else existing_policy
        collector_policy = "READ_ONLY_AUDIT" if collector_policy == "USER_CHOICE" else collector_policy

    # A browser extension that was switched on again is no longer one to think about removing.
    if item_id.startswith(("chrome-ext:", "browser-ext:")) and existing_policy == "USER_CHOICE" and result["extra"].get("enabled") is True:
        existing_policy = None
        collector_policy = "MANUAL_VENDOR" if collector_policy == "USER_CHOICE" else collector_policy

    # A confirmed editor unpin releases only a pin observed in that editor's previous index.
    if (
        item_id.startswith(("vscode-ext:", "cursor-ext:", "antigravity-ext:"))
        and existing_policy == "PINNED_GUARDRAIL"
        and existing_item.get("extra", {}).get("pinned") is True
        and result["extra"].get("pinned") is False
    ):
        existing_policy = None

    if item_id.startswith("brew-formula:") and existing_item is None and "pinned" in result["extra"] and result["extra"]["pinned"] is None:          # the first time it is seen, and nobody could say
        collector_policy, result["extra"]["pin_unknown"] = "USER_CHOICE", True

    # The same for a formula: pinning it in Homebrew protects it right away, and unpinning it releases it.
    if item_id.startswith("brew-formula:") and isinstance(existing_item, dict):
        if collector_policy == "PINNED_GUARDRAIL":
            existing_policy, existing_item = None, dict(existing_item, update_method=None)
        elif existing_policy == "PINNED_GUARDRAIL" and result["extra"].get("pinned") is False and True in ((existing_item.get("extra") or {}).get("pinned"), (existing_item.get("extra") or {}).get("was_pinned")):
            existing_policy = None
        elif existing_policy == "PINNED_GUARDRAIL" and result["extra"].get("pinned", 0) is None and True in ((existing_item.get("extra") or {}).get("pinned"), (existing_item.get("extra") or {}).get("was_pinned")):
            result["extra"]["was_pinned"] = True             # so that taking the pin away is still noticed after a scan that could not tell
        # Homebrew did not say whether it is pinned. Until it does, nothing updates it by itself; after that it is what it was.
        if "pinned" in result["extra"] and result["extra"]["pinned"] is None:
            if existing_item is not None and (existing_policy == "SAFE_AUTO" or existing_policy == "USER_CHOICE" and (existing_item.get("extra") or {}).get("pin_unknown")):
                existing_policy, existing_item, collector_policy = None, dict(existing_item, update_method=None), "USER_CHOICE"
                result["extra"]["pin_unknown"] = True
        elif existing_policy == "USER_CHOICE" and existing_item is not None and (existing_item.get("extra") or {}).get("pin_unknown"):
            existing_policy = None

    if matched_policy_rule and matched_policy_rule.get("update_policy") in VALID_POLICY_SET:
        resolved_policy = str(matched_policy_rule["update_policy"])
    elif existing_policy in VALID_POLICY_SET and existing_policy != "UNCLASSIFIED":
        resolved_policy = str(existing_policy)
    elif collector_policy in VALID_POLICY_SET and collector_policy != "UNCLASSIFIED":
        resolved_policy = str(collector_policy)
    else:
        resolved_policy = "UNCLASSIFIED"

    result["update_policy"] = resolved_policy

    # Resolve update_method: explicit policy rule > collector default > existing item
    resolved_method: str | None = result.get("update_method")
    if resolved_method is None and isinstance(existing_item, dict):
        resolved_method = existing_item.get("update_method")

    if matched_policy_rule is not None and "update_method" in matched_policy_rule:
        resolved_method = matched_policy_rule["update_method"]
    else:
        for rule in matched_note_rules:
            if "update_method" in rule and rule["update_method"] is not None:
                resolved_method = rule["update_method"]
                break

    # A rule for a whole family can name the item itself: {id} is what comes after the first colon.
    result["update_method"] = str(resolved_method).replace("{id}", _TWIN.sub("", item_id).partition(":")[2]) if resolved_method is not None else None

    # Merge notes without clobbering existing curated notes
    # What a rule says comes from the rule as it is now, and only when it counts: advice of one that lost to another rule can say the opposite.
    ruled = {part for rule in [*(exact_map.values() if isinstance(exact_map, dict) else ()), *pattern_rules] if isinstance(rule, dict) for part in _parts(rule.get("notes"))}
    once = str(((existing_item or {}).get("extra") or {}).get("rule_notes") or "").split()          # what a rule said the last time, also when that rule is gone
    note_parts: list[str | None] = [
        " | ".join(part for part in _parts(existing_item.get("notes")) if part not in ruled and _note_id(part) not in once) if isinstance(existing_item, dict) else None,
        " | ".join(part for part in _parts(result.get("notes")) if part not in ruled and _note_id(part) not in str(result["extra"].get("rule_notes") or "").split()),
    ]
    if matched_policy_rule is not None:
        note_parts.append(matched_policy_rule.get("notes"))
    for rule in matched_note_rules:
        if rule is not matched_policy_rule and rule.get("update_policy") in (None, resolved_policy):
            note_parts.append(rule.get("notes"))

    result["notes"] = _merge_notes(*note_parts)
    result["extra"].pop("rule_notes", None)
    if says := [_note_id(part) for notes in note_parts[2:] for part in _parts(notes)]:
        result["extra"]["rule_notes"] = " ".join(dict.fromkeys(says))
    return result


def _normalize_fresh_item(raw: dict[str, Any], today_str: str) -> dict[str, Any]:
    """Ensure a fresh collector item has all canonical fields. A name goes into a command as one word, whatever is in it."""
    method = raw.get("update_method")
    for word in {str(raw.get("name") or ""), str(raw["id"]).rpartition(":")[2]} if method else ():
        if word and word in method and re.search(r"[^\w@./+:~ =-]", word) and shlex.quote(word) not in method and "'" not in method:          # not inside what is quoted already
            method = method.replace(word, shlex.quote(word))
        elif word and word in method and (" " in word or word.startswith("-")) and re.match(r"(brew|npm|pnpm|bun|uv|pipx|cargo|dotnet|go|gem|gh|code|cursor)\s", method):
            method = None                                    # no package is called that, and as words of a command it would mean something else
            break
    return make_item(
        id=raw["id"],
        name=raw.get("name", raw["id"]),
        category=raw.get("category", "uncategorized"),
        source=raw.get("source", "unknown"),
        version=raw.get("version"),
        path=raw.get("path"),
        update_policy=raw.get("update_policy", "UNCLASSIFIED"),
        update_method=method,
        notes=raw.get("notes", ""),
        extra=raw.get("extra"),
        today=today_str,
    )


def _access_denied(path: str | None) -> bool:
    """True if macOS refuses to list `path` or its folder, or keeps it in iCloud alone, so a missing item proves nothing."""
    if not path or path[0] not in "/~":
        return False
    full = os.path.expanduser(path)
    if readonly.in_cloud(full):
        return True
    for folder in (full, os.path.dirname(full)):
        try:
            with os.scandir(folder):
                pass
        except PermissionError:
            return True
        except OSError:
            continue
    return False


def _turned_to_nothing(value: Any) -> bool:
    return value in (None, False, 0, "", [], {}, "0") or isinstance(value, str) and value.strip().lower() in ("disabled", "off", "unknown", "none", "missing", "not installed", "not running", "unsigned", "empty", "stopped", "no")


def _parts(notes: Any) -> list[str]:
    return [part.strip() for part in str(notes or "").split(" | ") if part.strip()]


def _note_id(part: str) -> str:
    return hashlib.sha256(part.encode()).hexdigest()[:8]


def _shape(part: str) -> str:
    """What a note is about: the name in name=value, or its first two words."""
    return m[1] if (m := re.match(r"([\w.-]+)=", part)) else " ".join(re.findall(r"[A-Za-z]+", part)[:2]).lower()


def _without_last_scan(existing: dict[str, Any], fresh: dict[str, Any], policies: dict[str, Any]) -> str:
    """The notes of an item without what an earlier scan said, or the firewall would be both on and off after a while."""
    said, now = (existing.get("extra") or {}).get("scan_notes"), _parts(fresh.get("notes"))
    if isinstance(said, list):
        return " | ".join(part for part in _parts(existing.get("notes")) if _note_id(part) not in said)
    if not now:
        return str(existing.get("notes") or "")
    ruled = {part for rule in [*policies.get("exact", {}).values(), *policies.get("patterns", [])] if isinstance(rule, dict) for part in _parts(rule.get("notes"))}          # from before scans wrote down which notes are theirs
    # A note that somebody wrote can start with the same words. Only one that says nearly the same is from an earlier scan.
    alike = lambda part: any(_shape(part) == _shape(new) and ("=" in _shape(part) + part[:len(_shape(part)) + 1] or SequenceMatcher(None, re.sub(r"\d+", "#", part), re.sub(r"\d+", "#", new)).ratio() > .7) for new in now)  # noqa: E731
    scanned = lambda part: str(existing["id"]).startswith("path-audit:") and re.fullmatch(r"Clean: 0 [^|]*\(\d+ entries scanned\)|\d+ (?:broken symlink|world-writable item)\(s\): (?:[~/][^,|]*(?:, )?)+(?: ?\(\+\d+ more\))?", part)  # noqa: E731          # the whole of what the scan writes
    numbers = [re.compile(re.sub(r"\d[\d.,]*", r"\\d[\\d.,]*", re.sub(r"(?<=\d) [KMGT]?B\b", " [KMGT]?B", re.escape(new).replace(r"\ ", " ").replace(r"\.", ".").replace(".", r"\.")))) for new in now]          # the same words with other numbers in them
    sentences = lambda text: [s for s in re.split(r"(?<=[.!?])\s+", text) if s]  # noqa: E731
    known = [s for new in now for s in sentences(new)]
    # What somebody wrote behind it stays, also when the sentence of the scan itself is another one by now.
    behind = lambda part: next((part[m.end():].lstrip(" .;,").rstrip(" ;,") for new in numbers if (m := new.match(part)) and re.match(r"[\s.;,]|$", part[m.end():])), None)  # noqa: E731
    own = lambda text: [s for s in sentences(text) if s not in known and not re.match(r"(Pins|Project): ", s)]  # noqa: E731          # these two are always from a scan, also when what they name is gone
    added = lambda part: "" if scanned(part) else " ".join(own(rest)) if (rest := behind(part)) is not None else " ".join(s for s in own(part) if all(SequenceMatcher(None, s, k).ratio() < .6 for k in known))  # noqa: E731
    return " | ".join(kept for part in _parts(existing.get("notes")) if (kept := part if part in ruled or not scanned(part) and not alike(part) else added(part)))


_STATES = ("enabled", "pinned", "state", "digest", "image_id", "exposed_all_interfaces", "reachable_from_network")


def _state_changes(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """What else is different about an item than its version, when that matters for what may be done with it."""
    out = ["it is back"] if old.get("status", "active") != "active" and not (old.get("extra") or {}).get("counted_in_group") else []
    before, now = old.get("extra") or {}, new.get("extra") or {}
    out += [f"{name}: {before[name]} -> {now[name]}" for name in _STATES if name in before and name in now and before[name] != now[name]]
    if old.get("update_policy") != new.get("update_policy"):
        out.append(f"policy: {old.get('update_policy')} -> {new.get('update_policy')}")
    return out


def keep_what_holds_others(items: list[dict[str, Any]]) -> None:
    """Nobody is asked to remove a folder or an app that has something in it which must stay."""
    kept = {os.path.expanduser(str(i["path"])).rstrip("/") + "/": i for i in items if i.get("status", "active") == "active" and i.get("update_policy") in ("IT_MSP", "PINNED_GUARDRAIL") and str(i.get("path") or "")[:1] in ("/", "~")}
    for item in items:
        if item.get("update_policy") != "USER_CHOICE" or item.get("status", "active") != "active" or str(item.get("path") or "")[:1] not in ("/", "~"):
            continue
        place = os.path.expanduser(str(item["path"])).rstrip("/") + "/"
        inside = next((other for path, other in kept.items() if path != place and path.startswith(place)), None)
        if inside:
            item["update_policy"], item["update_method"] = str(inside["update_policy"]), None
            item["notes"] = _merge_notes(item.get("notes"), f"Do NOT remove: {inside['name']} is inside it, and that must stay.")


def merge_catalog(
    existing_items: list[dict[str, Any]],
    fresh_items: list[dict[str, Any]],
    policies: dict[str, Any],
    today: str | None = None,
    doubt: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Merge fresh collector items into an existing catalog without ever deleting absent items.

    `doubt`: something the collector needs did not answer this time (see watch.py). Then what is missing stays as last seen,
    a value that turned into nothing keeps its last one, and nothing is newly called a leftover.
    """
    today_str = today_iso(today)

    existing_by_id: dict[str, dict[str, Any]] = {}
    for item in existing_items:
        if isinstance(item, dict) and item.get("id"):
            if str(item["id"]) in existing_by_id:            # one of them would be lost without a word
                raise ValueError(f"The catalog has two records with the id {privacy.clean_text(str(item['id']))}, so it was left as it is. Take one out, or restore the file from git")
            existing_by_id[str(item["id"])] = item

    cleaned: dict[str, dict[str, Any]] = {}
    for old_id, item in existing_by_id.items():
        item = privacy.clean_item(item)
        if item["id"] in cleaned:                            # without the private part they look the same, and both have a history
            item["id"] = f"{item['id']}~{hashlib.sha256(old_id.encode()).hexdigest()[:6]}"
        cleaned[item["id"]] = item
    existing_by_id = cleaned

    # Two different things with one id would hide each other, so they are named in the diff.
    fresh_by_id: dict[str, dict[str, Any]] = {}
    collisions: list[dict[str, Any]] = []
    for raw in fresh_items:
        if not isinstance(raw, dict) or not raw.get("id"):
            continue
        item = privacy.clean_item(_normalize_fresh_item(raw, today_str))
        mark = hashlib.sha256("\n".join(str(v) for v in (item["path"], item["name"], item["source"], item["extra"].get("project_path"))).encode()).hexdigest()[:6]
        if f"{item['id']}~{mark}" in existing_by_id:         # it was the second one with this id, and stays that when the first one is gone
            item["id"] = f"{item['id']}~{mark}"
        item_id = item["id"]
        twin = fresh_by_id.get(item_id)
        if twin and (twin["name"], twin["path"], twin["source"], twin["extra"].get("project_path")) != (item["name"], item["path"], item["source"], item["extra"].get("project_path")):
            collisions.append({"id": item_id, "name": item["name"], "paths": sorted({str(twin["path"]), str(item["path"])})})
            # Both are kept. The one that has had this id stays with it, and the other one gets something of its own behind it.
            same = lambda one, had=existing_by_id.get(item_id) or {}: sum(had.get(k) == one[k] for k in ("path", "name", "source")) + ((had.get("extra") or {}).get("project_path") == one["extra"].get("project_path"))  # noqa: E731
            if item_id in existing_by_id and same(item) > same(twin):
                item, twin = twin, item
                fresh_by_id[item_id] = twin
            mark = hashlib.sha256("\n".join(str(v) for v in (item["path"], item["name"], item["source"], item["extra"].get("project_path"))).encode()).hexdigest()[:6]
            item = {**item, "id": f"{item_id}~{mark}"}
            item_id = item["id"]
        fresh_by_id[item_id] = item

    # Ten files listed one by one, or eleven as a group: then the other form is not gone, only counted differently.
    regrouped = {str(other) for item in fresh_by_id.values() for other in item["extra"].pop("covers", ())}

    # A probe that could not run says nothing about what it lists: its error item names the ID
    # prefix it covers, and those records stay as last seen instead of turning absent.
    unobserved = tuple(
        prefix
        for item in fresh_by_id.values()
        if isinstance(prefix := item["extra"].get("unobserved_prefix"), str) and prefix
    )

    diff: dict[str, list[dict[str, Any]]] = {
        "added": [],
        "changed": [],
        "absent": [],
        "unclassified": [],
        "unobserved": [],
        "unsure": [],
        "collisions": collisions,
    }

    merged_items: list[dict[str, Any]] = []

    for item_id in sorted(fresh_by_id):
        fresh = fresh_by_id[item_id]
        existing = existing_by_id.get(item_id)
        if doubt and existing is None and item_id.startswith("orphan-"):          # its name alone would call it a leftover
            continue
        # Same rule for single fields: keep the last value a failed probe could not refresh.
        old_extra = (existing or {}).get("extra") or {}
        for field in fresh["extra"].pop("unobserved_fields", ()):
            if field in old_extra:
                fresh["extra"][field] = old_extra[field]
        if doubt and existing and existing.get("status", "active") == "active":
            for field, value in old_extra.items():
                if value and field not in LEFTOVER and field in fresh["extra"] and _turned_to_nothing(fresh["extra"][field]):
                    if field in _STATES or value is True:          # it can also be true, and then somebody has to hear of it
                        diff["unsure"].append({"id": item_id, "name": fresh["name"], "field": field, "was": value, "read": fresh["extra"][field]})
                    fresh["extra"][field] = value
        if doubt and not old_extra.get("orphaned"):
            for field in LEFTOVER:
                if fresh["extra"].get(field) is True and old_extra.get(field) is not True:
                    fresh["extra"][field] = False
        # A version or state that could not be read this time does not replace a known one. A collector that did read
        # everything and found no version says so with `observed`: then an old pin or address must not come back.
        observed = fresh["extra"].pop("observed", False)
        if not observed and fresh["version"] in (None, "unknown") and existing and existing.get("status", "active") == "active":
            if existing.get("version"):
                fresh["version"] = existing["version"]
                for field, value in old_extra.items():
                    if fresh["extra"].get(field) is None:
                        fresh["extra"][field] = value
        said = [_note_id(part) for part in _parts(fresh["notes"])]
        merged = apply_policies(fresh, policies, existing_item=existing and {**existing, "notes": _without_last_scan(existing, fresh, policies)})
        if said:
            merged["extra"]["scan_notes"] = said

        if existing is not None:
            merged["first_seen"] = str(existing.get("first_seen") or today_str)
            merged["last_seen"] = today_str
            merged["status"] = "active"
            merged["absent_since"] = None

            old_version = existing.get("version")
            new_version = merged.get("version")
            what = _state_changes(existing, merged)
            if old_version != new_version or what:
                diff["changed"].append(
                    {
                        "id": item_id,
                        "name": merged["name"],
                        "category": merged["category"],
                        "old_version": old_version,
                        "new_version": new_version,
                        "update_policy": merged["update_policy"],
                        **({"what": what} if what else {}),
                    }
                )
        else:
            merged["first_seen"] = today_str
            merged["last_seen"] = today_str
            merged["status"] = "active"
            merged["absent_since"] = None
            diff["added"].append(
                {
                    "id": item_id,
                    "name": merged["name"],
                    "category": merged["category"],
                    "version": merged["version"],
                    "update_policy": merged["update_policy"],
                }
            )

        if merged["update_policy"] == "UNCLASSIFIED":
            diff["unclassified"].append(
                {
                    "id": item_id,
                    "name": merged["name"],
                    "category": merged["category"],
                    "source": merged["source"],
                    "version": merged["version"],
                }
            )

        merged_items.append(merged)

    for item_id in sorted(existing_by_id):
        if item_id in fresh_by_id:
            continue
        existing = existing_by_id[item_id]
        was_active = existing.get("status", "active") == "active"
        if existing.get("category") == "probe-error":
            continue  # the probe works again; its error record was never an inventory item

        if was_active and (doubt and item_id not in regrouped or item_id.startswith(unobserved) or _access_denied(existing.get("path"))):
            merged_items.append(apply_policies(existing, policies, existing_item=existing))          # a rule that changed counts for these too
            diff["unobserved"].append({"id": item_id, "last_seen": existing.get("last_seen")})
            continue

        absent_item = dict(existing)
        absent_item["extra"] = dict(existing.get("extra") or {})
        absent_item["status"] = "absent"
        absent_item["first_seen"] = str(existing.get("first_seen") or today_str)
        absent_item["last_seen"] = str(existing.get("last_seen") or absent_item["first_seen"])
        absent_item["absent_since"] = str(existing.get("absent_since") or today_str)
        if item_id in regrouped:
            absent_item["extra"]["counted_in_group"] = True

        if was_active and item_id not in regrouped:
            diff["absent"].append(
                {
                    "id": item_id,
                    "name": str(absent_item.get("name", item_id)),
                    "category": str(absent_item.get("category", "")),
                    "last_seen": absent_item["last_seen"],
                    "absent_since": absent_item["absent_since"],
                    "update_policy": str(absent_item.get("update_policy", "UNCLASSIFIED")),
                }
            )

        merged_items.append(absent_item)

    merged_items.sort(key=lambda x: x["id"])
    for key in diff:
        diff[key].sort(key=lambda x: x["id"])

    return merged_items, diff


def validate_catalog(items: list[dict[str, Any]], domain: str) -> list[str]:
    """Validate schema compliance, unique IDs, policy enum, and zero-secrets guardrail."""
    errors: list[str] = []
    if not isinstance(items, list):
        return [f"[{domain}] catalog 'items' must be a list"]

    seen_ids: set[str] = set()

    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            errors.append(f"[{domain}] item #{idx} is not a dict")
            continue

        missing = [f for f in REQUIRED_FIELDS if f not in item]
        if missing:
            errors.append(f"[{domain}] item #{idx} ({item.get('id', '?')}) missing fields: {', '.join(missing)}")

        item_id = item.get("id")
        if not isinstance(item_id, str) or not item_id.strip():
            errors.append(f"[{domain}] item #{idx} has invalid/empty 'id'")
        else:
            if item_id in seen_ids:
                errors.append(f"[{domain}] duplicate id: {item_id if not scan_secrets(item_id) else f'#{idx}'}")
            seen_ids.add(item_id)

        label = item_id if isinstance(item_id, str) and item_id and not scan_secrets(item_id) else f"#{idx}"          # an error must not print what it is about

        for req_str in ("name", "category", "source"):
            val = item.get(req_str)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"[{domain}] item {label}: '{req_str}' must be a non-empty string")

        for opt_str in ("version", "path", "update_method", "absent_since"):
            val = item.get(opt_str)
            if val is not None and not isinstance(val, str):
                errors.append(f"[{domain}] item {label}: '{opt_str}' must be str or null")

        if not isinstance(item.get("notes", ""), str):
            errors.append(f"[{domain}] item {label}: 'notes' must be a string")

        if not isinstance(item.get("extra"), dict):
            errors.append(f"[{domain}] item {label}: 'extra' must be an object/dict")

        policy = item.get("update_policy")
        if policy not in VALID_POLICY_SET:
            errors.append(f"[{domain}] item {label}: invalid update_policy {policy!r}")

        status = item.get("status")
        if status not in VALID_STATUSES:
            errors.append(f"[{domain}] item {label}: invalid status {status!r}")
        elif status == "active" and item.get("absent_since") is not None:
            errors.append(f"[{domain}] item {label}: active item must have absent_since=null")
        elif status == "absent" and (
            not isinstance(item.get("absent_since"), str)
            or not _ISO_DATE_RE.match(item["absent_since"])
        ):
            errors.append(f"[{domain}] item {label}: absent item must have YYYY-MM-DD absent_since")

        for date_field in ("first_seen", "last_seen"):
            dval = item.get(date_field)
            if not isinstance(dval, str) or not _ISO_DATE_RE.match(dval):
                errors.append(f"[{domain}] item {label}: '{date_field}' must be YYYY-MM-DD")

        serialized_item = json.dumps(item, ensure_ascii=False, sort_keys=True)
        for secret_name in scan_secrets(serialized_item):
            errors.append(f"[{domain}] item {label}: SECRET DETECTED ({secret_name})")

    # Full-document secret scan in case a secret spans fields (unlikely, belt-and-suspenders)
    if not any("SECRET DETECTED" in e for e in errors):
        full_serialized = json.dumps(items, ensure_ascii=False, sort_keys=True)
        for secret_name in scan_secrets(full_serialized):
            errors.append(f"[{domain}] catalog: SECRET DETECTED ({secret_name})")

    return [privacy.clean_text(e) for e in errors]


def _md_cell(value: Any, *, code: bool = False) -> str:
    if value is None:
        return "—"
    text = str(value).replace("\r\n", " ").replace("\n", " ").replace("\r", " ").strip()
    if not text:
        return "—"
    text = text.replace("|", "\\|")
    if code:
        text = text.replace("`", "\\`")
        return f"`{text}`"
    return text


def summarize_items(items: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute counts by status and update_policy for a catalog."""
    status_counts = Counter(item.get("status", "active") for item in items)
    policy_counts = Counter(
        item.get("update_policy", "UNCLASSIFIED")
        for item in items
        if item.get("status", "active") == "active"
    )
    all_policy_counts = Counter(item.get("update_policy", "UNCLASSIFIED") for item in items)
    return {
        "total": len(items),
        "active": status_counts.get("active", 0),
        "absent": status_counts.get("absent", 0),
        "unclassified": policy_counts.get("UNCLASSIFIED", 0),
        "by_status": dict(sorted(status_counts.items())),
        "by_policy_active": {p: policy_counts[p] for p in VALID_POLICIES if policy_counts.get(p)},
        "by_policy_all": {p: all_policy_counts[p] for p in VALID_POLICIES if all_policy_counts.get(p)},
    }


def render_domain_md(
    domain: str,
    title: str,
    items: list[dict[str, Any]],
    meta: dict[str, Any],
) -> str:
    """Render a domain catalog into clean, grouped Markdown documentation."""
    stats = summarize_items(items)
    generated_at = meta.get("generated_at") or utc_now_iso()
    host = meta.get("host") or "local-mac"

    lines: list[str] = [
        f"# {title} (`{domain}`)",
        "",
        f"- **Last synced:** `{generated_at}`",
        f"- **Host:** `{host}`",
        f"- **Total items:** {stats['total']} (active: {stats['active']}, absent: {stats['absent']}, unclassified active: {stats['unclassified']})",
        f"- **Catalog JSON:** [`../catalog/{domain}.json`](../catalog/{domain}.json)",
        "",
        "## Summary by Policy (Active Items)",
        "",
        "| Policy | Active Count |",
        "| --- | ---: |",
    ]

    if stats["by_policy_active"]:
        for policy, count in stats["by_policy_active"].items():
            lines.append(f"| `{policy}` | {count} |")
    else:
        lines.append("| — | 0 |")

    lines.append("")

    # Group items by category, then source
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in items:
        grouped[str(item.get("category", "uncategorized"))].append(item)

    if not grouped:
        lines.append("_No items recorded in this domain yet._")
        lines.append("")
        return "\n".join(lines)

    for category in sorted(grouped):
        cat_items = sorted(
            grouped[category],
            key=lambda x: (
                0 if x.get("status", "active") == "active" else 1,
                str(x.get("source", "")),
                str(x.get("name", "")).lower(),
                str(x.get("id", "")),
            ),
        )
        active_in_cat = sum(1 for x in cat_items if x.get("status", "active") == "active")
        absent_in_cat = len(cat_items) - active_in_cat
        lines.append(f"## {category} ({active_in_cat} active, {absent_in_cat} absent)")
        lines.append("")
        lines.append("| ID | Name | Version | Policy | Status | Source | Update Method | Path | Notes |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for item in cat_items:
            status_str = str(item.get("status", "active"))
            if status_str == "absent" and item.get("absent_since"):
                status_str = f"absent ({item['absent_since']})"
            lines.append(
                "| "
                + " | ".join(
                    [
                        _md_cell(item.get("id"), code=True),
                        _md_cell(item.get("name")),
                        _md_cell(item.get("version"), code=bool(item.get("version"))),
                        _md_cell(item.get("update_policy"), code=True),
                        _md_cell(status_str),
                        _md_cell(item.get("source")),
                        _md_cell(item.get("update_method"), code=bool(item.get("update_method"))),
                        _md_cell(item.get("path"), code=bool(item.get("path"))),
                        _md_cell(item.get("notes")),
                    ]
                )
                + " |"
            )
        lines.append("")

    return "\n".join(lines)


def render_index_md(
    domain_summaries: list[dict[str, Any]],
    diff: dict[str, Any] | None,
) -> str:
    """Render inventory/INDEX.md summarizing all domains, policies, and the latest diff."""
    total_items = sum(s.get("total", 0) for s in domain_summaries)
    total_active = sum(s.get("active", 0) for s in domain_summaries)
    total_absent = sum(s.get("absent", 0) for s in domain_summaries)
    total_unclassified = sum(s.get("unclassified", 0) for s in domain_summaries)

    global_policies: Counter[str] = Counter()
    for s in domain_summaries:
        for policy, count in (s.get("by_policy_active") or {}).items():
            global_policies[policy] += int(count)

    generated_at = utc_now_iso()
    lines: list[str] = [
        "# Mac Inventory Library Index",
        "",
        f"- **Generated:** `{generated_at}`",
        f"- **Domains:** {len(domain_summaries)}",
        f"- **Totals:** {total_items} tracked items ({total_active} active, {total_absent} absent, {total_unclassified} unclassified active)",
        "- **Guardrails:** [GUARDRAILS.md](GUARDRAILS.md) | **Policies:** [policies.json](policies.json)",
        "",
        "## Domains",
        "",
        "| Domain | Title | Active | Absent | Unclassified | Last Synced | Catalog |",
        "| --- | --- | ---: | ---: | ---: | --- | --- |",
    ]

    for s in sorted(domain_summaries, key=lambda x: x["domain"]):
        dom = s["domain"]
        title = s.get("title", dom)
        lines.append(
            f"| [`{dom}`](docs/{dom}.md) | {_md_cell(title)} | {s.get('active', 0)} | "
            f"{s.get('absent', 0)} | {s.get('unclassified', 0)} | "
            f"{_md_cell(s.get('generated_at'), code=True)} | "
            f"[JSON](catalog/{dom}.json) |"
        )

    lines.extend(
        [
            "",
            "## Active Items by Update Policy",
            "",
            "| Update Policy | Active Count |",
            "| --- | ---: |",
        ]
    )
    for policy in VALID_POLICIES:
        count = global_policies.get(policy, 0)
        if count:
            lines.append(f"| `{policy}` | {count} |")

    if diff is not None:
        added = diff.get("added") or []
        changed = diff.get("changed") or []
        absent = diff.get("absent") or []
        unclassified = diff.get("unclassified") or []

        lines.extend(
            [
                "",
                "## Latest Sync Diff",
                "",
                f"- **Added:** {len(added)}",
                f"- **Version changed:** {len(changed)}",
                f"- **Newly absent:** {len(absent)}",
                f"- **Unclassified active:** {len(unclassified)}",
            ]
        )

        if added:
            lines.extend(["", "### Newly Added", "", "| Domain | ID | Name | Version | Policy |", "| --- | --- | --- | --- | --- |"])
            for entry in added[:100]:
                lines.append(
                    f"| {_md_cell(entry.get('domain'), code=True)} | {_md_cell(entry.get('id'), code=True)} | "
                    f"{_md_cell(entry.get('name'))} | {_md_cell(entry.get('version'), code=bool(entry.get('version')))} | "
                    f"{_md_cell(entry.get('update_policy'), code=True)} |"
                )
            if len(added) > 100:
                lines.append(f"\n_...and {len(added) - 100} more (see `last_diff.json`)._")

        if changed:
            lines.extend(["", "### Version Changed", "", "| Domain | ID | Name | Old Version | New Version | Policy |", "| --- | --- | --- | --- | --- | --- |"])
            for entry in changed[:100]:
                lines.append(
                    f"| {_md_cell(entry.get('domain'), code=True)} | {_md_cell(entry.get('id'), code=True)} | "
                    f"{_md_cell(entry.get('name'))} | {_md_cell(entry.get('old_version'), code=bool(entry.get('old_version')))} | "
                    f"{_md_cell(entry.get('new_version'), code=bool(entry.get('new_version')))} | "
                    f"{_md_cell(entry.get('update_policy'), code=True)} |"
                )
            if len(changed) > 100:
                lines.append(f"\n_...and {len(changed) - 100} more (see `last_diff.json`)._")

        if absent:
            lines.extend(["", "### Newly Absent", "", "| Domain | ID | Name | Last Seen | Absent Since | Policy |", "| --- | --- | --- | --- | --- | --- |"])
            for entry in absent[:100]:
                lines.append(
                    f"| {_md_cell(entry.get('domain'), code=True)} | {_md_cell(entry.get('id'), code=True)} | "
                    f"{_md_cell(entry.get('name'))} | {_md_cell(entry.get('last_seen'), code=True)} | "
                    f"{_md_cell(entry.get('absent_since'), code=True)} | {_md_cell(entry.get('update_policy'), code=True)} |"
                )
            if len(absent) > 100:
                lines.append(f"\n_...and {len(absent) - 100} more (see `last_diff.json`)._")

        if unclassified:
            lines.extend(["", "### Unclassified Active Items (Needs Policy Triage)", "", "| Domain | ID | Name | Category | Source | Version |", "| --- | --- | --- | --- | --- | --- |"])
            for entry in unclassified[:100]:
                lines.append(
                    f"| {_md_cell(entry.get('domain'), code=True)} | {_md_cell(entry.get('id'), code=True)} | "
                    f"{_md_cell(entry.get('name'))} | {_md_cell(entry.get('category'))} | "
                    f"{_md_cell(entry.get('source'))} | {_md_cell(entry.get('version'), code=bool(entry.get('version')))} |"
                )
            if len(unclassified) > 100:
                lines.append(f"\n_...and {len(unclassified) - 100} more (see `last_diff.json`)._")

    lines.append("")
    return "\n".join(lines)
