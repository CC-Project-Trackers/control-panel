"""Read JSON, JSON with comments, and TOML, and change one entry without touching the rest of the file.

App config files belong to the user and to the apps. Every edit here keeps the other bytes as they are,
and is checked by parsing the result: if anything but the intended entry changed, nothing is written.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import re
import tomllib
from typing import Any

from .paths import spare


class ConfigError(Exception):
    """The file can't be read or can't be edited safely."""


# ---------------------------------------------------------------- JSON with comments
class _Node:
    __slots__ = ("start", "end", "value", "members")

    def __init__(self, start: int, end: int, value: Any, members: list | None = None):
        self.start, self.end, self.value, self.members = start, end, value, members


_DECODER = json.JSONDecoder()


def _skip(text: str, i: int) -> int:
    while i < len(text):
        if text[i] in " \t\r\n\ufeff":
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                raise ConfigError("unfinished comment")
            i = end + 2
        else:
            break
    return i


def _parse(text: str, i: int) -> _Node:
    i = _skip(text, i)
    if i >= len(text):
        raise ConfigError("unexpected end of file")
    if text[i] == "{":
        start, members, value = i, [], {}
        i = _skip(text, i + 1)
        while i < len(text) and text[i] != "}":
            key_start = i
            try:
                key, i = _DECODER.raw_decode(text, i)
            except ValueError as error:
                raise ConfigError(f"bad key at character {i}") from error
            i = _skip(text, i)
            if not isinstance(key, str) or text[i:i + 1] != ":":
                raise ConfigError(f"expected ':' at character {i}")
            child = _parse(text, i + 1)
            members.append((key, key_start, child))
            value[key] = child.value
            i = _skip(text, child.end)
            if text[i:i + 1] == ",":
                i = _skip(text, i + 1)
            elif text[i:i + 1] != "}":
                raise ConfigError(f"expected ',' or '}}' at character {i}")
        if i >= len(text):
            raise ConfigError("unfinished object")
        return _Node(start, i + 1, value, members)
    if text[i] == "[":
        start, items = i, []
        i = _skip(text, i + 1)
        while i < len(text) and text[i] != "]":
            child = _parse(text, i)
            items.append(child.value)
            i = _skip(text, child.end)
            if text[i:i + 1] == ",":
                i = _skip(text, i + 1)
            elif text[i:i + 1] != "]":
                raise ConfigError(f"expected ',' or ']' at character {i}")
        if i >= len(text):
            raise ConfigError("unfinished list")
        return _Node(start, i + 1, items)
    try:
        value, end = _DECODER.raw_decode(text, i)
    except ValueError as error:
        raise ConfigError(f"bad value at character {i}") from error
    return _Node(i, end, value)


def _document(text: str) -> _Node:
    node = _parse(text, 0)
    if _skip(text, node.end) != len(text):
        raise ConfigError("extra text after the end of the document")
    return node


def loads_json(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return _document(text).value


def _find(node: _Node, path: list[str]) -> tuple[_Node, int]:
    """Deepest existing object along `path`, and how many keys were found."""
    depth = 0
    for key in path:
        child = next((c for k, _, c in reversed(node.members or []) if k == key), None)
        if child is None:
            break
        if child.members is None:
            raise ConfigError(f"'{key}' is not an object")
        node, depth = child, depth + 1
    return node, depth


def _line_indent(text: str, i: int) -> str | None:
    """Leading whitespace of the line, if only whitespace comes before position i."""
    head = text[text.rfind("\n", 0, i) + 1:i]
    return head if not head.strip() else None


def _indent_unit(text: str) -> str:
    match = re.search(r"\n([ \t]+)\S", text)
    return ("\t" if match.group(1)[0] == "\t" else match.group(1)) if match else "  "


def _json_set(text: str, path: list[str], name: str, value: Any) -> str:
    if not text.strip():
        text = "{}\n"
    root = _document(text)
    if root.members is None:
        raise ConfigError("the file is not a JSON object")
    target, depth = _find(root, path)
    keys = path[depth:] + [name]
    for key in reversed(keys[1:]):
        value = {key: value}
    key = keys[0]
    unit = _indent_unit(text)
    existing = next((m for m in target.members if m[0] == key), None)
    if existing:
        indent = _line_indent(text, existing[1])
        body = json.dumps(value, indent=unit, ensure_ascii=False).replace("\n", "\n" + (indent or ""))
        return text[:existing[2].start] + body + text[existing[2].end:]
    if target.members:
        _, key_start, last = target.members[-1]
        indent = _line_indent(text, key_start)
        after = _skip(text, last.end)
        has_comma = text[after:after + 1] == ","
        at = after + 1 if has_comma else last.end
        lead = "" if has_comma else ","
        if indent is None:
            return text[:at] + f"{lead} {json.dumps(key)}: {json.dumps(value, ensure_ascii=False)}" + text[at:]
        body = json.dumps(value, indent=unit, ensure_ascii=False).replace("\n", "\n" + indent)
        return text[:at] + f"{lead}\n{indent}{json.dumps(key)}: {body}" + text[at:]
    line = text[text.rfind("\n", 0, target.start) + 1:target.start]
    outer = re.match(r"[ \t]*", line).group(0)
    indent = outer + unit
    body = json.dumps(value, indent=unit, ensure_ascii=False).replace("\n", "\n" + indent)
    inner = text[target.start + 1:target.end - 1].strip()
    keep = f"\n{indent}{inner}" if inner else ""
    return text[:target.start] + f"{{{keep}\n{indent}{json.dumps(key)}: {body}\n{outer}}}" + text[target.end:]


def _json_remove(text: str, path: list[str], name: str) -> str:
    node, depth = _find(_document(text), path)
    members = node.members or []
    index = next((i for i, m in enumerate(members) if m[0] == name), None)
    if depth < len(path) or index is None:
        raise ConfigError(f"'{name}' is not in this file")
    _, start, child = members[index]
    if len(members) == 1:
        after = _skip(text, child.end)
        tail = text[child.end:after] + text[after + 1:node.end - 1] if text[after] == "," else text[child.end:node.end - 1]
        inner = text[node.start + 1:start] + tail
        return text[:node.start + 1] + (inner if inner.strip() else "") + text[node.end - 1:]
    if index < len(members) - 1:
        comma = _skip(text, child.end)
        end, notes = comma + 1, text[child.end:comma].strip()          # a comment between the entry and its comma stays
        while end < len(text) and text[end] in " \t\r\n":
            end += 1
        return text[:start] + (notes + "\n" + text[text.rfind("\n", 0, start) + 1:start] if notes else "") + text[end:]
    previous = members[index - 1][2]
    comma = _skip(text, previous.end)
    notes, rest = (text[previous.end:comma] + text[comma + 1:start]).rstrip(), text[child.end:]          # comments between the two stay
    if "//" in notes.rpartition("\n")[2] and not rest.lstrip(" \t").startswith("\n"):
        notes += "\n"                                        # or the closing bracket would become part of the comment
    return text[:previous.end] + notes + rest


# ---------------------------------------------------------------- TOML
_BARE = re.compile(r"^[A-Za-z0-9_-]+$")


def _toml_key(key: str) -> str:
    return key if _BARE.match(key) else json.dumps(key, ensure_ascii=False)


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007F")
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{_toml_key(k)} = {_toml_value(v)}" for k, v in value.items()) + " }"
    raise ConfigError(f"can't write a {type(value).__name__} to TOML")


def _toml_table(path: list[str], value: dict[str, Any]) -> str:
    lines = ["[" + ".".join(map(_toml_key, path)) + "]"]
    lines += [f"{_toml_key(k)} = {_toml_value(v)}" for k, v in value.items() if not isinstance(v, dict)]
    text = "\n".join(lines) + "\n"
    for key, child in value.items():
        if isinstance(child, dict):
            text += "\n" + _toml_table(path + [key], child)
    return text


def _toml_headers(text: str) -> list[tuple[int, list[str], bool]]:
    """(line number, table path, is array of tables) for each header, ignoring look-alikes in strings and lists."""
    found, quote, depth = [], None, 0
    for number, line in enumerate(text.splitlines(keepends=True)):
        stripped = line.strip()
        if quote is None and depth == 0 and stripped.startswith("["):
            try:
                node: Any = tomllib.loads(stripped + "\n")
            except tomllib.TOMLDecodeError as error:
                raise ConfigError(f"can't read line {number + 1}") from error
            path, is_array = [], stripped.startswith("[[")
            while isinstance(node, (dict, list)) and node:
                if isinstance(node, list):
                    node = node[0]
                    continue
                key = next(iter(node))
                path.append(key)
                node = node[key]
            found.append((number, path, is_array))
            continue
        i = 0
        while i < len(line):
            if quote:
                if quote in ('"""', '"') and line[i] == "\\":
                    i += 2
                    continue
                if line.startswith(quote, i):
                    i += len(quote)
                    quote = None
                    continue
            elif line[i] == "#":
                break
            elif line.startswith(('"""', "'''"), i):
                quote = line[i:i + 3]
                i += 3
                continue
            elif line[i] in "\"'":
                quote = line[i]
            elif line[i] in "[{":
                depth += 1
            elif line[i] in "]}":
                depth -= 1
            i += 1
        if quote in ('"', "'"):
            quote = None
    return found


def _toml_blocks(text: str, path: list[str]) -> tuple[list[str], list[tuple[int, int]]]:
    """Line ranges of the table at `path` and its sub-tables. A comment above the next table stays with that table."""
    lines = text.splitlines(keepends=True)
    headers = _toml_headers(text)
    blocks = []
    for position, (number, table, _) in enumerate(headers):
        if table[:len(path)] != path:
            continue
        end = headers[position + 1][0] if position + 1 < len(headers) else len(lines)
        while end - 1 > number and (not lines[end - 1].strip() or lines[end - 1].lstrip().startswith("#")):
            end -= 1
        blocks.append((number, end))
    return lines, blocks


def _toml_remove(text: str, path: list[str], name: str) -> str:
    lines, blocks = _toml_blocks(text, path + [name])
    if not blocks:                                   # a single line inside the table; the caller checks the result
        lines, around = _toml_blocks(text, path)
        for start, end in around[:1]:
            for number in range(start + 1, end):
                if re.match(rf"\s*{re.escape(_toml_key(name))}\s*=", lines[number]):
                    del lines[number]
                    return "".join(lines)
        raise ConfigError(f"'{name}' has no table of its own in this file")
    for start, end in reversed(blocks):
        while end < len(lines) and not lines[end].strip():
            end += 1
        del lines[start:end]
        while start == len(lines) and lines and not lines[-1].strip():      # it was the last table: its blank line goes too
            lines.pop()
            start -= 1
    return "".join(lines)


def _toml_set(text: str, path: list[str], name: str, value: Any) -> str:
    if isinstance(value, dict):
        data = tomllib.loads(text)
        for key in path:
            data = data.get(key, {})
        if name in data:
            text = _toml_remove(text, path, name)
        body = text.rstrip("\n")
        return (body + "\n\n" if body else "") + _toml_table(path + [name], value)
    lines, blocks = _toml_blocks(text, path)
    exact = next(((n, e) for (n, e) in blocks
                  if next(t for i, t, _ in _toml_headers(text) if i == n) == path), None)
    new = f"{_toml_key(name)} = {_toml_value(value)}\n"
    if exact is None:
        body = text.rstrip("\n")
        return (body + "\n\n" if body else "") + "[" + ".".join(map(_toml_key, path)) + "]\n" + new
    start, end = exact
    for number in range(start + 1, end):
        if re.match(rf"\s*{re.escape(_toml_key(name))}\s*=", lines[number]):
            simple = re.match(r"""(\s*[^=]+=\s*)(?:true|false|[\w.+-]+|"(?:[^"\\]|\\.)*"|'[^']*')(\s*#.*)$""", lines[number].rstrip("\r\n"))
            lines[number] = f"{simple[1]}{_toml_value(value)}{simple[2]}\n" if simple else new          # a comment behind it stays
            return "".join(lines)
    if not lines[end - 1].endswith("\n"):
        lines[end - 1] += "\n"
    lines.insert(end, new)
    return "".join(lines)


# ---------------------------------------------------------------- public API
def loads(text: str, fmt: str) -> Any:
    try:
        return tomllib.loads(text) if fmt == "toml" else loads_json(text)
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(str(error)) from error


def load(path: str | Path) -> Any:
    """Parsed config, {} if the file is missing. Raises ConfigError if it can't be read."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return {}
    except OSError as error:
        raise ConfigError(error.strerror or "can't be opened") from error
    if not text.strip():
        return {}
    return loads(text, "toml" if path.suffix == ".toml" else "json")


def get_entry(data: Any, path: list[str], name: str) -> Any:
    for key in path:
        data = data.get(key) if isinstance(data, dict) else None
    return data.get(name) if isinstance(data, dict) else None


def edited(text: str, fmt: str, path: list[str], name: str, value: Any = None, *, remove: bool = False) -> str:
    """New file text with one entry set or removed, verified by parsing it back."""
    before = loads(text, fmt) if text.strip() else {}
    expected = copy.deepcopy(before)
    node = expected
    for key in path:
        node = node.setdefault(key, {})
        if not isinstance(node, dict):
            raise ConfigError(f"'{key}' is not a table")
    if remove:
        if name not in node:
            raise ConfigError(f"'{name}' is not in this file")
        del node[name]
        result = (_toml_remove if fmt == "toml" else _json_remove)(text, path, name)
    else:
        node[name] = value
        result = (_toml_set if fmt == "toml" else _json_set)(text, path, name, value)
    if _prune(loads(result, fmt) if result.strip() else {}, path) != _prune(expected, path):
        raise ConfigError("this file is laid out in a way that can't be edited safely; change it by hand")
    return result


def _prune(data: Any, path: list[str]) -> Any:
    """Treat a missing container and an empty one as the same (TOML can't show an empty parent)."""
    data = copy.deepcopy(data)
    for length in range(len(path), 0, -1):
        node = data
        for key in path[:length - 1]:
            node = node.get(key, {}) if isinstance(node, dict) else {}
        if isinstance(node, dict) and node.get(path[length - 1]) == {}:
            del node[path[length - 1]]
    return data


def write_atomic(path: str | Path, text: str, *, expected: str | None, mode: int | None = None, tmp: Path | None = None) -> None:
    """Replace a file in one step. `expected` is the text it must still hold (None: it must not exist). `mode` is who may read it, when that has to change too.
    `tmp` is where it is made first, for a caller that has written that name down in case of a crash."""
    real = Path(os.path.realpath(path))
    try:
        current: str | None = real.read_bytes().decode("utf-8", errors="surrogateescape")
        mode = mode or real.stat().st_mode & 0o777
    except FileNotFoundError:
        current, mode = None, mode or 0o600
    if current != expected:
        raise ConfigError("the file changed while this was being prepared; try again")
    real.parent.mkdir(parents=True, exist_ok=True)
    tmp = tmp or spare(real)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(text.encode("utf-8", errors="surrogateescape"))
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        try:                                                 # an app can have saved something while this was being written
            now: str | None = real.read_bytes().decode("utf-8", errors="surrogateescape")
        except FileNotFoundError:
            now = None
        if now != expected:
            raise ConfigError("the file changed while this was being prepared; try again")
        os.replace(tmp, real)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def read_raw(path: str | Path) -> str | None:
    try:
        return Path(os.path.realpath(path)).read_bytes().decode("utf-8", errors="surrogateescape")
    except FileNotFoundError:
        return None
    except OSError as error:
        raise ConfigError(error.strerror or "can't be opened") from error
