"""Keeps passwords, keys and personal addresses out of the catalogs, whichever collector they come from.

Collectors leave such values out themselves. This is applied to every record as well, because one that forgets
would write a password into a file that is committed and exported. Pure Python 3.11+ standard library only.
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
from typing import Any
from urllib.parse import urlsplit

HIDDEN = "<REDACTED>"

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}")),
    ("gitlab_token", re.compile(r"glpat-[A-Za-z0-9_-]{16,}")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{30,}")),
    ("slack_token", re.compile(r"xox[abeoprs]-[A-Za-z0-9-]{10,}")),
    ("google_api_key", re.compile(r"AIza[A-Za-z0-9_-]{30,}")),
    ("stripe_key", re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("sk_api_key", re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}")),
    ("xai_api_key", re.compile(r"xai-[A-Za-z0-9_-]{20,}")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("basic_auth", re.compile(r"(?i)\bauthorization:\s*basic\s+[A-Za-z0-9+/=]{8,}")),
    ("private_key_block", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    ("jwt_token", re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\.(?:[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?|[A-Za-z0-9_-]{2,7}\.[A-Za-z0-9_-]{16,})")),
    ("url_password", re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s/@:'\"<>\[\]]*:(?!<REDACTED>|\*{3})[^\s/@'\"<>]+@")),
)

_KEY_WORD = r"(?:key|token|secret|passw(?:or)?d|passwd|pwd|passphrase|credentials?|auth|dsn|cookie|database_url|connection_string)"
_BLOCK = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\Z)", re.S)
_URL = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]{1,30}://(?:<REDACTED>|[^\s\"'<>`|])+")
_HEADER = re.compile(r"(?i)\b((?:proxy-)?authorization|x-api-key|api-key|cookie)(\s*[:=]\s*)(?!<REDACTED>)(?:(?:basic|bearer|digest|token)\s+)?[^\s\"'|,;]+")
_FLAG = re.compile(rf"(?i)(?<![\w-])(--?[\w-]*{_KEY_WORD})(=|\s+)(?!<REDACTED>|-)(\"[^\"]*\"|'[^']*'|[^\s\"'|]+)")
_ASSIGNED = re.compile(rf"(?i)(?<![\w.-])([A-Za-z_]\w*{_KEY_WORD}|{_KEY_WORD})(=)(?!<REDACTED>|(?:unset|true|false|none|null|yes|no|on|off|unknown|enabled|disabled|\d{{1,2}})(?![\w-]))(\"[^\"]*\"|'[^']*'|[^\s,;|\"')\]]+)")
_PASSED = re.compile(r"(?<![\w-])(-e|--env|--build-arg)([ =])([A-Za-z_]\w*)=(?!<REDACTED>)(\"[^\"]*\"|'[^']*'|\S+)")
_EMAIL = re.compile(r"(?<![\w.+/-])(?!git@|hg@|svn@|aws@)([A-Za-z0-9._%+-]+)@((?:[A-Za-z0-9-]+\.)+(?:com|net|org|edu|gov|io|dev|me|co|us|uk|de|nl|fr|app|ai|email|cloud|info|biz)\b)(?![\w:]|\.xpi)")
_ACCOUNT = re.compile(r"\b([A-Za-z]*(?:Drive|[Bb]ox))-[^/\s@|]+@[A-Za-z0-9.-]+[A-Za-z0-9]")          # how macOS names the folder of a cloud drive
_PRINTER = re.compile(r"\b(dnssd|ipps?|lpd|socket|usb)://(?!<REDACTED>)[^\s|\"']+")          # says where on the network it is, and often its serial number
_COMMANDS = {"command", "args", "argv", "cmd", "hook", "run", "exec", "shebang", "interpreter", "program_arguments"}
_ADDON_IDS = {"extension_id", "allowed_extensions", "addon_id"}          # these often look like an e-mail address
_SIGN_IN = re.compile(r"(?<![\w-])(-u|-U|--user|--proxy-user|--basic|--basic-auth)([ =])([\"']?)([^\s:\"'/]*):(?!<REDACTED>|//)([^\s\"']+)")          # curl -u name:password, or :token
_ACCOUNTS = re.compile(r"(?i)(?:^|[\s/])(docker|podman|nerdctl|buildah|kubectl|compose|run|exec|chroot|setpriv|gosu|su-exec)(?=\s|$)")          # there 1000:1000 says who, and not with which password
_HEADER_ARG = re.compile(r"(?i)(?<![\w-])(-H|--header)([= ]?)([\"']?)([A-Za-z][\w-]*):\s*(?!<REDACTED>)([^\"'\n]+)")
_FIRST = re.compile(r"^((?:env\s+)?(?:[A-Za-z_]\w*=(?:\"[^\"]*\"|'[^']*'|\S*)\s+)+)(?=\S)")          # name=value in front of a command
_VALUE = r"(?:\"[^\"]*\"|'[^']*'|[^\s;|&\"')]*)"
_SETTING = re.compile(rf"((?:^|[;&|(\n]|(?<![\w-])-\w*c\s+[\"']?|\b(?:then|do|else)\b)\s*(?:(?:export|declare|typeset|local|readonly|setenv|set|env)\s+(?:-\w+\s+)*)?)((?:[A-Za-z_]\w*={_VALUE}(?:\s+|(?=$|[;&|)])))+)")          # name=value where a shell expects a command
_NAMED = re.compile(r"(?i)(?:^|[_-])(?:password|passwd|passphrase|secret|api_?key|(?:access|auth|bearer|refresh|session)_?token|private_?key|client_?secret)$")          # a field that holds nothing else
_HOOK = re.compile(r"(?i)^(?:web-?hooks?|hooks?|services|token|key|secret|bot\d*)$")          # what comes after this in an address is what lets somebody in
_ENV = re.compile(r"(?<![\w-])([A-Z_][A-Z0-9_]{2,})=(?!<REDACTED>)(\"[^\"]*\"|'[^']*'|\S+)")


def looks_random(word: str) -> bool:
    """Whether a part of an address reads like a key instead of a name: long, with digits, and no words in it."""
    if len(word) < 20 or not re.fullmatch(r"[A-Za-z0-9_~=-]+", word):
        return False
    digits = sum(c.isdigit() for c in word)
    longest = max((len(w) for w in re.findall(r"[a-z]+|[A-Z][a-z]+", word)), default=0)
    if len(word) >= 24 and longest < 6 and len(re.findall(r"[a-z][A-Z]", word)) >= 4 and "-" not in word:
        return True                                          # capitals all over, and not one word in it
    return digits >= 3 and longest < 8 and not re.fullmatch(r"[\d.-]+", word)


def clean_url(url: str) -> str:
    """An address without a user name, password, key in its path, values of its parameters or fragment."""
    head, sep, rest = url.partition("://")
    if not sep:
        return url
    end = re.search(r"[).,;:]*$", rest)
    tail = end.group(0) if end else ""
    rest = rest[: len(rest) - len(tail)] if tail else rest
    rest = rest.partition("#")[0]
    rest, mark, query = rest.partition("?")
    host, slash, path = rest.partition("/")
    user, at, place = host.rpartition("@")
    host = f"{user}@{place}" if at and user in ("git", "hg", "svn") else place if at else host
    if head.lower() != "file":
        # A commit on a site for code is no secret. The same row of hex digits anywhere else can be a key.
        path = re.sub(r"(?<![^/])(?:bot)?\d{6,}:[A-Za-z0-9_-]{16,}", HIDDEN, path)          # a Telegram bot: who has this can write as that bot
        public = bool(re.search(r"(?i)(^|\.)(github|githubusercontent|gitlab|bitbucket|codeberg|huggingface|googlesource)\.(com|org|co)$", host.partition(":")[0].rpartition("@")[2]))
        parts, inside = [], not public and bool(re.search(r"(?i)hook", host))
        for part in () if public else re.findall(r"[0-9a-f]{40,}", path):
            path = path.replace(part, HIDDEN)
        if inside and (secret := next((n for n, part in enumerate(path.split("/")) if n and re.fullmatch(r"(?i)services|token|key|secret", path.split("/")[n - 1]) or re.search(r"\d", part)), None)) is not None:
            path = "/".join([*path.split("/")[:secret], HIDDEN])          # there the rest of the address is what lets somebody in, however short it is
        parts, inside = [], inside                             # a long row of hex digits is a commit, unless it comes after a word such as webhook
        for part in path.split("/"):
            parts.append(HIDDEN if looks_random(part) and (inside or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", part)) or inside and len(part) >= 8 and re.search(r"\d", part) and re.search(r"[A-Za-z]", part) else part)
            inside = inside or bool(_HOOK.match(part))
        path = "/".join(parts)
    names = "&".join(f"{p.partition('=')[0]}={HIDDEN}" if "=" in p else HIDDEN if looks_random(p) else p for p in query.split("&")) if mark else ""
    return f"{head}://{host}{slash}{path}{mark}{names}{tail}"


def clean_text(text: str) -> str:
    """The same text with everything that could be a password, a key or a personal address blanked."""
    if len(text) < 6:
        return text
    if "PRIVATE KEY" in text:
        text = _BLOCK.sub(HIDDEN, text)
    if "://" in text:
        text = _PRINTER.sub(lambda m: f"{m[1]}://{HIDDEN}", text)
        text = _URL.sub(lambda m: clean_url(m.group(0)), text)
    if "=" in text or ":" in text or "-" in text:
        text = _HEADER.sub(lambda m: f"{m[1]}{m[2]}{HIDDEN}", text)
        text = _PASSED.sub(lambda m: f"{m[1]}{m[2]}{m[3]}={HIDDEN}", text)
        if "=" in text:
            text = _ASSIGNED.sub(lambda m: f"{m[1]}={HIDDEN}", text)
    if "@" in text:
        text = _ACCOUNT.sub(lambda m: f"{m[1]}-{HIDDEN}", text)
        text = _EMAIL.sub(lambda m: f"{HIDDEN}@{m[2]}", text)
    for _, pattern in SECRET_PATTERNS:
        text = pattern.sub(HIDDEN, text)
    return text


def clean_command(text: str) -> str:
    """The same for something that gets started: there every value that is handed over by name counts as private."""
    text = _FIRST.sub(lambda m: re.sub(r"([A-Za-z_]\w*)=(?!<REDACTED>)(\"[^\"]*\"|'[^']*'|\S+)", lambda n: f"{n[1]}={HIDDEN}", m[1]), text)
    text = _SETTING.sub(lambda m: m[1] + re.sub(rf"([A-Za-z_]\w*)=(?!<REDACTED>|(?:unset|true|false|none|null|yes|no|on|off|unknown|enabled|disabled|\d{{1,2}})(?![\w-]))(?=[^\s;|&)])({_VALUE})", lambda n: f"{n[1]}={HIDDEN}", m[2]), text)
    text = _ENV.sub(lambda m: f"{m[1]}={HIDDEN}", text)
    text = _HEADER_ARG.sub(lambda m: f"{m[1]}{m[2]}{m[3]}{m[4]}: {HIDDEN}", text)
    text = _SIGN_IN.sub(lambda m: m.group(0) if (m[4].isdigit() or not m[4]) and m[5].isdigit() and _ACCOUNTS.search(m.string[:m.start()]) else f"{m[1]}{m[2]}{m[3]}{m[4]}:{HIDDEN}", text)
    return clean_text(_FLAG.sub(lambda m: f"{m[1]}{m[2]}{HIDDEN}", text))


def program(command: Any) -> str:
    """The name of the program in a command line, without the settings in front of it. Empty when that is not certain."""
    try:
        words = shlex.split(str(command))
    except ValueError:
        return ""
    while words and (re.match(r"[A-Za-z_]\w*=", words[0]) or os.path.basename(words[0]) == "env" and len(words) > 1 and not words[1].startswith("-")):
        words = words[1:]
    name = os.path.basename(words[0]) if words else ""
    return name if re.fullmatch(r"[A-Za-z0-9][\w.+@-]{0,63}", name) and not scan_secrets(name) and not looks_random(name) else ""


def clean_args(values: list[Any]) -> list[Any]:
    """The words of a command, where one can say that the next one is a password."""
    return _clean_list(values, True)


def _clean_list(values: list[Any], command: bool) -> list[Any]:
    out: list[Any] = []
    before = ""
    for value in values:
        if isinstance(value, str) and command:
            if re.fullmatch(rf"(?i)--?[\w-]*{_KEY_WORD}", before) and not value.startswith("-"):
                out.append(HIDDEN)
            elif re.fullmatch(r"(?i)-H|--header", before) and ":" in value:
                out.append(f"{value.partition(':')[0]}: {HIDDEN}")
            elif before in ("-u", "-U", "--user", "--proxy-user", "--basic", "--basic-auth") and re.fullmatch(r"[^\s:/]*:(?!//).+", value) and not (re.fullmatch(r"\d*:\d+", value) and any(isinstance(v, str) and _ACCOUNTS.search(v) for v in values)):          # not the number of an account and its group, as for docker
                out.append(f"{value.partition(':')[0]}:{HIDDEN}")
            elif before in ("-e", "--env", "--build-arg") and "=" in value:
                out.append(f"{value.partition('=')[0]}={HIDDEN}")
            else:
                out.append(clean_command(value))
            before = value
        else:
            out.append(clean(value, command))
    return out


def clean(value: Any, command: bool = False) -> Any:
    """A whole value, with everything inside it."""
    if isinstance(value, str):
        return clean_command(value) if command else clean_text(value)
    if isinstance(value, dict):
        return {(clean_text(k) if isinstance(k, str) else k): v if k in _ADDON_IDS and not scan_secrets(str(v)) else HIDDEN if isinstance(k, str) and _NAMED.search(k) and isinstance(v, str) and v and not re.fullmatch(r"(?i)unset|set|present|missing|none|unknown|yes|no|true|false|(?-i:[A-Z][A-Z0-9_]*)|[~/].*", v) else clean(v, command or str(k).lower() in _COMMANDS) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return _clean_list(list(value), command)
    return value


_PIN = re.compile(r"(?<![\w./@:-])([^\s/,:|]+):(?!<REDACTED>|(?:current|latest|stable|main|master|edge|nightly|beta|alpine|slim|lts|next|release|bookworm|trixie)(?=[\s,|.]|$)|v?\d{1,3}(?:\.\d+)*(?:[-.][a-z0-9]+)*(?=[\s,|.]|$))[^\s,|]+")          # redis:7 has a version behind it, alice:orchid has not


def _without_sign_in(item: dict[str, Any], out: dict[str, Any]) -> None:
    """An earlier version took the password in `--user name:password` of a server for the version of a program."""
    if str(item.get("id", "")).startswith("mcp-server:"):
        out["notes"] = re.sub(r"Pins: [^|]*", lambda m: _PIN.sub(lambda n: f"{n[1]}:{HIDDEN}", m[0]), str(out.get("notes") or ""))          # also of an account that is not in its settings any more
    extra = out.get("extra")
    if not isinstance(extra, dict) or not isinstance(extra.get("args"), list):
        return
    for who in {m[1] for a in extra["args"] if isinstance(a, str) and (m := re.search(r"([^\s=:/]+:) ?<REDACTED>$", a))}:
        said = [str(p) for p in (item.get("extra") or {}).get("version_pins") or () if str(p).startswith(who)]          # as it was written down, before it was cleaned
        if said:
            extra["version_pins"] = [p for p in extra.get("version_pins") or () if not str(p).startswith(who)]
        if out.get("version") and any(p.partition(":")[2].strip() in (item.get("version"), out["version"]) for p in said):
            out["version"] = None
        out["notes"] = re.sub(rf"(?<![\w.-]){re.escape(who)}(?!<REDACTED>)[^\s,|]+", lambda _: f"{who}{HIDDEN}", str(out.get("notes") or ""))


def _hook_program(item: dict[str, Any], out: dict[str, Any]) -> None:
    """An earlier version called a hook after the first word of its command, also when that was a setting with a password in it."""
    extra = out.get("extra")
    first = re.match(r"(?:env\s+)?([A-Za-z_]\w*)=<REDACTED>", str(extra.get("command") or "")) if isinstance(extra, dict) else None
    said = str(((item.get("extra") or {}) if first else {}).get("provider") or "")
    if not first or not re.match(rf"(?i){re.escape(first[1])}\W", said) and not re.match(rf"(?i){re.escape(first[1]).replace('_', '[-_]')}[-_=]", said):
        return
    name = program(extra["command"]) or "command"
    slug = re.sub(r"[^a-z0-9]+", "-", said.lower()).strip("-")
    for key in ("id", "name", "notes"):
        out[key] = re.sub(re.escape(slug), lambda _: name.lower(), str(out.get(key) or "").replace(said, name), flags=re.I)
    extra["provider"] = name


def clean_item(item: dict[str, Any]) -> dict[str, Any]:
    """A record without private values. Its id only changes when there is one in it, so that history stays with it."""
    out = {k: clean(v, k in _COMMANDS) for k, v in item.items()}
    _without_sign_in(item, out)
    if str(item.get("id", "")).startswith("agent-hook:"):
        _hook_program(item, out)
        if out["id"] != item["id"]:
            return out
    name = str(item.get("id", ""))
    if scan_secrets(name) or "://" in name:
        return out
    if not _ACCOUNT.search(name) and not name.startswith(("browser-ext:", "firefox-addon:", "chrome-ext:")) and out["id"] != name:          # the id of an add-on can look like an e-mail address
        return {**out, "id": f"{out['id']}-{hashlib.sha256(name.encode()).hexdigest()[:6]}"}
    for text in (name, str(item.get("name")), str(item.get("path"))):
        for found in re.findall(r"[\w.+%-]+@[\w-]+(?:\.[\w-]+)+", text) if _ACCOUNT.search(text) else ():
            address = found.split("-", 1)[-1].lower()
            written = r"[^a-z0-9]+".join(map(re.escape, re.findall(r"[a-z0-9]+", address)))          # as it looks in an id
            name = re.sub(written, "account-" + hashlib.sha256(address.encode()).hexdigest()[:4], name)
    return {**out, "id": name}


def scan_secrets(text: str) -> list[str]:
    """Names of the kinds of secrets found in a text, never the values."""
    return [name for name, pattern in SECRET_PATTERNS if pattern.search(text)]


def host_of(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""
