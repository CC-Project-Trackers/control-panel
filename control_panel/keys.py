"""Keys and tokens, kept apart from everything that is saved.

A restore point never holds a key. Each one is replaced by a marker such as {{key:3f2a…}}, and the key itself goes into the
Mac's own Keychain, or on Ubuntu into its password store. Putting something back fills the markers in again, at the moment the file is written.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
from typing import Any, Iterable

from . import system
from .paths import P, Shared, private_dir, read_text, write_private
from .redact import ASSIGNED, BLOCK, INSIDE, MASK, SHAPES, VAULT, Vault, header, hide, in_header, in_urls, is_reference, is_talk, looks_secret, says_it, sensitive_name, sign_in, spots

SERVICE = f"{system.NAME} restore points"
MARK = re.compile(r"\{\{key:([0-9a-f]{20})\}\}")
_WHOLE = re.compile(r"(\{\{key:[0-9a-f]{20}\}\})")
NUMBER = "{{number}}"                        # {"{{number}}": "{{key:…}}"} stands for a key that was written as a number
_PART = 2400                                 # the security tool reads at most 4096 characters a line
_writing = Shared("keys")                    # looking whether a key is there and keeping one happen together, also with two panels


class KeyMissing(Exception):
    def __init__(self, ids: Iterable[str]) -> None:
        super().__init__("a key is missing")
        self.ids = sorted(set(ids))


class KeyUnfit(Exception):
    """A key that was typed can't be written into this kind of file."""


def _salt() -> bytes:
    """Random, made once. It makes the markers say nothing about the keys behind them."""
    file = private_dir(P.state) / "marker-salt"
    try:
        if len(salt := file.read_bytes()) == 32:
            return salt
    except OSError:
        pass
    salt = secrets.token_bytes(32)
    with os.fdopen(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as handle:
        handle.write(salt)
    return salt


def _security(*argv: str, lines: str | None = None) -> str | None:
    try:
        done = subprocess.run(["/usr/bin/security", *argv], input=lines or "", capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


class Keys:
    """The login keychain, or for a throwaway home folder a keychain file of its own."""

    def _file(self) -> str | None:
        if P.real_home:
            return None
        file = private_dir(P.state) / "keys.keychain-db"
        if not file.exists():
            _security("create-keychain", "-p", "", str(file))
            _security("set-keychain-settings", str(file))
        return str(file)

    def get(self, key_id: str) -> str | None:
        parts, place = [], [f] if (f := self._file()) else []
        while (text := _security("find-generic-password", "-s", SERVICE, "-a", f"{key_id}.{len(parts)}", "-w", *place)) is not None:
            parts.append(text.strip())
            if len(parts[-1]) < _PART:
                break
        else:                                             # the last piece is always a shorter one, so without it the rest is only a part of the key
            return None
        try:
            value = base64.b64decode("".join(parts)).decode()
        except ValueError:
            return None
        return value if parts else None

    @staticmethod
    def name(value: str) -> str:
        return hmac.new(_salt(), value.encode(), hashlib.sha256).hexdigest()[:20]

    unsure: set[str] = set()          # keys that were only half written, and that could not be taken out again
    fresh: set[str] = set()           # keys that `new` really put in. One that turned out to be there already is not among them

    def put(self, value: str, key_id: str | None = None, *, new: bool = False) -> str | None:
        """Keep a key. The value is passed through a pipe, never as part of a command others could see.
        `key_id` is given when the key belongs to a point from another Mac, whose markers were made there.
        `new` never replaces one that is here, also when the store could not say so a moment ago."""
        if key_id and not re.fullmatch(r"[0-9a-f]{20}", key_id):          # it becomes part of a command below
            return None
        with _writing:
            self.fresh.discard(key_id or self.name(value))
            return self._put(value, key_id, new)

    def _put(self, value: str, key_id: str | None, new: bool) -> str | None:
        key_id, text, place = key_id or self.name(value), base64.b64encode(value.encode()).decode(), self._file()
        if self.get(key_id) == value:
            return key_id
        parts = [text[i:i + _PART] for i in range(0, len(text), _PART)]
        if len(parts[-1]) == _PART:
            parts.append("")
        for n, part in enumerate(parts):          # without -U the Keychain itself refuses when there is one already
            if _security("-i", lines=f'add-generic-password {"" if new else "-U "}-s "{SERVICE}" -a {key_id}.{n} -w "{part}"' + (f' "{place}"' if place else "") + "\n") is None and new:
                return self._half(key_id, n)
        if self.get(key_id) != value:
            return self._half(key_id, len(parts) if new else 0)
        if new:
            self.fresh.add(key_id)
        return key_id

    def _half(self, key_id: str, written: int) -> None:
        """Take out the pieces that were written before it went wrong. Never one that was here already."""
        place = [f] if (f := self._file()) else []
        if not all([_security("delete-generic-password", "-s", SERVICE, "-a", f"{key_id}.{n}", *place) is not None for n in range(written)]):
            self.unsure.add(key_id)

    def forget(self, ids: Iterable[str]) -> None:
        place = [f] if (f := self._file()) else []
        for key_id in ids:
            n = 0
            while _security("delete-generic-password", "-s", SERVICE, "-a", f"{key_id}.{n}", *place) is not None:
                n += 1


    def gone(self, key_id: str) -> bool:
        """Take a key out again that was put in just now, and say whether that is certain. A Keychain that is locked does not say that it did."""
        first = _security("delete-generic-password", "-s", SERVICE, "-a", f"{key_id}.0", *([f] if (f := self._file()) else []))
        n = 1
        while first is not None and _security("delete-generic-password", "-s", SERVICE, "-a", f"{key_id}.{n}", *([f] if (f := self._file()) else [])) is not None:
            n += 1
        return first is not None


class LinuxKeys(Keys):
    """Ubuntu's password store ("Passwords and Keys"), which is locked with the person's own password."""

    @staticmethod
    def _tool(*argv: str, text: str = "") -> str | None:
        try:
            done = subprocess.run(["secret-tool", *argv], input=text, capture_output=True, text=True, timeout=120)      # it may ask to be unlocked first
        except (OSError, subprocess.SubprocessError):
            return None
        return done.stdout if done.returncode == 0 else None

    def _where(self, key_id: str) -> list[str]:
        return ["service", SERVICE, "key", key_id, *([] if P.real_home else ["home", str(P.home)])]

    def get(self, key_id: str) -> str | None:
        text = self._tool("lookup", *self._where(key_id))
        try:
            return base64.b64decode(text.strip(), validate=True).decode() if text and text.strip() else None
        except ValueError:
            return None

    def _nothing(self, key_id: str) -> bool:
        """Whether the store says there is no such key. secret-tool is silent then, and gives a reason when it could not look."""
        try:
            done = subprocess.run(["secret-tool", "lookup", *self._where(key_id)], capture_output=True, text=True, timeout=120)
        except (OSError, subprocess.SubprocessError):
            return False
        return done.returncode == 1 and "secret-tool:" not in done.stderr

    def _put(self, value: str, key_id: str | None, new: bool) -> str | None:
        key_id = key_id or self.name(value)
        if self.get(key_id) != value:
            if new and not self._nothing(key_id):
                return None
            self._tool("store", "--label", f"{SERVICE}: a key", *self._where(key_id), text=base64.b64encode(value.encode()).decode())
            if new and self.get(key_id) == value:
                self.fresh.add(key_id)
            elif new and not self.gone(key_id):          # there was none before, so what is there now came from here
                self.unsure.add(key_id)
        return key_id if self.get(key_id) == value else None

    def forget(self, ids: Iterable[str]) -> None:
        for key_id in ids:
            self._tool("clear", *self._where(key_id))

    def gone(self, key_id: str) -> bool:
        self.forget([key_id])
        return self._nothing(key_id)                       # a store that does not answer says nothing


KEYS: Keys = LinuxKeys() if system.LINUX else Keys()


# ------------------------------------------------------------------ which keys somebody typed here
def typed() -> set[str]:
    """The markers of keys that were typed on this computer. Any other is kept exactly as it stood in its file, with every \\ and quote written the way that file does."""
    try:
        return {str(k) for k in json.loads(read_text(P.state / "typed-keys.json") or "[]")}
    except (ValueError, TypeError):
        return set()


def was_typed(ids: Iterable[str]) -> None:
    with _writing:
        write_private(private_dir(P.state) / "typed-keys.json", json.dumps(sorted(typed() | set(ids))))


# ------------------------------------------------------------------ taking keys out
Found = dict[str, dict[str, Any]]


def _marker(value: str, name: str, found: Found, wide: bool = True) -> str:
    """`wide` is for a key from the person's own settings: it is the same key wherever else it turns up."""
    key_id = Keys.name(value)
    known = found.setdefault(key_id, {"value": value, "name": name or "a key"})
    known["wide"] = known.get("wide") or wide
    return "{{key:" + key_id + "}}"


def _swap(text: str, values: dict[str, str], found: Found, wide: bool = True) -> str:
    for value in sorted(values, key=len, reverse=True):
        if value in text:                                 # but never inside a marker
            text = "".join(part if n % 2 else part.replace(value, _marker(value, values[value], found, wide)) if value in part else part for n, part in enumerate(_WHOLE.split(text)))
    return text


def _telling(value: str) -> bool:
    """Whether a key is special enough to be the same key wherever it turns up. A short one, a small number or an everyday word can be anything."""
    return len(value) >= (8 if re.fullmatch(r"[\d._]+", value) else 6) and not is_talk(value)


def everywhere(found: Found) -> dict[str, str]:
    """The keys that have to go wherever they are written, by value."""
    return {k["value"]: k["name"] for k in found.values() if _telling(k["value"]) and (k.get("wide") or re.search(r"\d|\W", k["value"]))}


def _at(text: str, places: list[tuple[int, int, str]], found: Found, wide: bool = True) -> str:
    for start, stop, name in reversed(places):
        text = text[:start] + _marker(text[start:stop], name, found, wide) + text[stop:]
    return text


def mask_entry(entry: Any, found: Found) -> Any:
    """A server's settings with every key replaced by a marker. The keys are added to `found` by marker."""
    vault = Vault()
    vault.learn_entry(entry)
    values = {v: n for v, n in vault.values.items() if not MARK.search(v)}

    def heading(name: str, value: Any) -> Any:
        """One header. A short key would not be noticed by how it looks."""
        out = walk(value, name)
        if isinstance(out, str) and out == value and (key := in_header(name, value)):
            return value[:value.rindex(key)] + _marker(key, name, found) + value[value.rindex(key) + len(key):]
        return out

    def walk(node: Any, name: str = "") -> Any:
        if isinstance(node, (int, float)) and not isinstance(node, bool):
            return {NUMBER: _marker(json.dumps(node), name.lstrip("-"), found)} if says_it(name, str(node)) else node
        if isinstance(node, str):
            front, eq, value = node.partition("=")
            if says_it(name, node):
                return _marker(node, name.lstrip("-"), found)
            if eq and re.fullmatch(r"[\w.-]+", front) and says_it(front, value):
                return f"{front}={_marker(value, front.lstrip('-'), found)}"
            if (head := header(node)) and not _telling(head[1]) and not is_reference(head[1]) and "$" not in head[1]:
                return node[:-len(head[1])] + _marker(head[1], head[0], found)
            if key := sign_in(name, node):
                return node[:-len(key)] + _marker(key, "password", found)
            node = _at(node, sorted({s[:2]: s for s in in_urls(node, long=12)}.values()), found)
            return _swap(_at(node, spots(node, own=True), found) if " " in node else node, values, found)
        if isinstance(node, list):                        # an option says what the word after it is
            return [walk(v, before if isinstance(before, str) and before.startswith("-") and "=" not in before else "") for before, v in zip(["", *node], node)]
        if isinstance(node, dict) and name in ("headers", "http_headers"):
            return {k: heading(str(k), v) for k, v in node.items()}
        return {k: walk(v, str(k)) for k, v in node.items()} if isinstance(node, dict) else node
    return walk(entry)


def _own(entry: Any) -> list[str]:
    found: Found = {}
    mask_entry(entry, found)
    values = {k["value"] for k in found.values()}
    values |= {m[1] for v in values if (m := re.fullmatch(r"(?i)(?:bearer|basic|token|apikey|api-key)\s+(\S+)", v))}          # it can also be repeated without the word in front
    return sorted(values, key=len, reverse=True)


def without(text: str, entry: Any) -> str:
    """What a server said, without the keys from its own settings. It can repeat a short one that would not be noticed otherwise."""
    for value in _own(entry):
        text = re.sub(rf"(?<!\w){re.escape(value)}(?!\w)", MASK, text)
    return hide(text)


def without_any(names: list[str], entry: Any) -> list[str]:
    """The same for names a server made up, where a key can be in the middle, as in `account_4821`."""
    values = [v for v in _own(entry) if len(v) > 2]
    for value in values:
        names = [name.replace(value, MASK) for name in names]
    return [VAULT.scrub(name) for name in names]


def mask_text(text: str, found: Found, *, settings: bool, prose: bool = False, env: bool = False, code: bool = False) -> str:
    """The same for a whole file. `settings` are the person's own. Anything else came with a skill, where examples stay as they are."""
    own = settings and not prose
    text = _at(text, spots(text, own=own, prose=prose, env=env, code=code), found, wide=settings)
    values = {v: n for v, n in [*((v, n) for v, n in VAULT.values.items() if not is_talk(v)), *everywhere(found).items()] if v in text}
    vault = Vault()
    for match in ASSIGNED.finditer(text):
        name, value = match.group(1), next(g for g in match.groups()[1:] if g)
        if re.fullmatch(r"[\d._]+|true|false|null|none", value, re.I):
            continue
        if re.match(r"\$|~|/|sha\d+[-:]", value):                 # a reference, a path or a checksum
            continue
        if settings or (sensitive_name(name) and looks_secret(value) and not re.match(r"\w+://", value)):
            vault.learn(name, value)
    for match in INSIDE.finditer(text):                         # several on one line, and inside a command
        name, value = match.group(1), next(g for g in match.groups()[1:] if g)
        if sensitive_name(name) and not re.match(r"\$|~|sha\d+[-:]", value) and not re.fullmatch(r"[\d._]+|true|false|null|none", value, re.I) and (own or looks_secret(value) and not re.match(r"\w+://", value)):
            vault.learn(name, value)
    values |= {block: "a private key" for block in BLOCK.findall(text)}
    for pattern in SHAPES if settings else SHAPES[:-1]:
        for match in pattern.finditer(text):
            value = re.sub(r"(?i)^(bearer|basic)\s+", "", match.group(0))
            if looks_secret(value) or not re.match(r"(?i)(bearer|basic)\s", match.group(0)):
                values.setdefault(value, "a key")
    values |= vault.values
    return _swap(text, {v: n for v, n in values.items() if not MARK.search(v) or v.startswith("-----")}, found, wide=settings)


def swap_quoted(text: str, left: Found, found: Found) -> str:
    """The same for keys that stand between quotes. The quotes stay, so that what comes back there is still a text and not a number."""
    for key in sorted(left.values(), key=lambda k: len(k["value"]), reverse=True):
        for raw in {key["value"], json.dumps(key["value"])[1:-1], json.dumps(key["value"], ensure_ascii=False)[1:-1]}:
            for quote in "\"'":
                if quote + raw + quote in text:
                    text = text.replace(quote + raw + quote, quote + _marker(raw, key["name"], found) + quote)
    return text


def readable(text: str) -> str:
    """A masked settings file that can be read as one again: a key that was a number leaves its marker there without quotes."""
    return re.sub(r"(?<=[:=,\[])(\s*)\{\{key:[0-9a-f]{20}\}\}(?=\s*(?:[,}\]#]|$))", r'\1""', text, flags=re.M)


# ------------------------------------------------------------------ putting keys back
def marks(node: Any) -> set[str]:
    if isinstance(node, str):
        return set(MARK.findall(node))
    children = node if isinstance(node, list) else node.values() if isinstance(node, dict) else []
    return set().union(*(marks(c) for c in children)) if children else set()


def _known(node: Any, new: dict[str, str] | None = None) -> dict[str, str]:
    known = {key_id: (new or {}).get(key_id) or KEYS.get(key_id) for key_id in marks(node)}
    if gone := [key_id for key_id, value in known.items() if value is None]:
        raise KeyMissing(gone)
    for value in known.values():
        VAULT.learn("key", value, always=True)
    return known  # type: ignore[return-value]


def fill_file(text: str, name: str, new: dict[str, str] | None = None) -> str:
    """The same for the text of a whole file. A key that was typed can have a quote in it, which has to be written the way that kind of file writes one.
    `new` are keys that were typed just now and are not kept yet, to see whether they fit."""
    known, kind, by_hand = _known(text, new), name.rpartition(".")[2].lower(), typed() | set(new or ())

    def put(match: re.Match[str]) -> str:
        key_id, value = match.group(1), known[match.group(1)]
        if key_id not in by_hand or Keys.name(value) == key_id:          # exactly what stood there
            return value
        line = text[text.rfind("\n", 0, match.start()) + 1:match.start()]
        quote = _open_quote(line)
        if re.fullmatch(r"[\w.+/=:@%,-]*", value) and (quote or kind not in ("json", "jsonc", "code-workspace", "toml")):          # nothing that means something in any file
            return value
        if kind in ("json", "jsonc", "code-workspace", "toml", "yaml", "yml") and quote == '"':
            return json.dumps(value, ensure_ascii=False)[1:-1].replace("\x7f", "\\u007F")
        if kind in ("json", "jsonc", "code-workspace", "toml") and not quote:
            return value if re.fullmatch(r"-?(0|[1-9]\d*)(\.\d+)?", value) else json.dumps(value, ensure_ascii=False)
        raise KeyUnfit(f"What you typed has a character in it that can’t be put into {name} safely, such as a quote. Leave that file out and write the key there yourself")
    return MARK.sub(put, text)


def _open_quote(line: str) -> str:
    """The quote that is still open at the end of this piece of a line."""
    quote, skip = "", False
    for char in line:
        if skip:
            skip = False
        elif char == "\\" and quote != "'":
            skip = True
        elif char in "\"'" and quote in ("", char):
            quote = "" if quote else char
    return quote


def fill(node: Any) -> Any:
    """Markers back to keys. Raises KeyMissing before anything is written if one is not in the Keychain."""
    known = _known(node)

    def walk(part: Any) -> Any:
        if isinstance(part, str):
            return MARK.sub(lambda m: known[m.group(1)], part)
        if isinstance(part, list):
            return [walk(v) for v in part]
        if isinstance(part, dict) and set(part) == {NUMBER}:
            text = walk(part[NUMBER])
            return json.loads(text) if re.fullmatch(r"-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?", text) else text          # 0123 is no number in these files
        return {k: walk(v) for k, v in part.items()} if isinstance(part, dict) else part
    return walk(node)
