"""Keep credentials out of the browser, the logs and the activity list.

Two layers: MCP entries are reduced to safe fields before they leave the scanner, and every response and log line
also goes through `VAULT.scrub`, which blanks known secret shapes and every secret value seen in a config file.
"""

from __future__ import annotations

import math
import re
import threading
from typing import Any, Iterator
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit

from inventory.schema import SECRET_PATTERNS as _PATTERNS

MASK = "••••••"
_SENSITIVE_NAME = re.compile(
    r"(?i)(api[-_]?key|access[-_]?key|private[-_]?key|secret|token|passw|pwd|credential|authorization|bearer|cookie|(^|[-_])(key|auth|pat|dsn)$|database_url|connection[-_]?string)")
# Names that say it all: what follows is a key, also when it is short or only digits. `max_tokens` and `password_rules` are not among them.
_SAYS_IT = re.compile(r"(?i)(passw(or)?d|pwd|pass(phrase|code|key)|secret|(api|access|private|auth|signing|encryption|master|session|service|license)[-_]?key|credentials?|token|(^|[-_.])(pass|pw))([-_]?\d+)?$")
_NOT_ONE = re.compile(r"(?i)(?:^|[^A-Za-z]|(?-i:(?<=[a-z])(?=[A-Z])))(max|min|num|per|next|prev|page|continuation|eos|bos|pad|unk|sep|cls|mask)[-_]?token$")          # how many, which page, or a sign between words. ADMIN_TOKEN is not "min token"
# What stands in the place of a key without being one, as a whole: a variable, a command, an example such as <key>, a path, an address, a checksum.
_REF = r"(?:\$\{\{[^{}]*\}\}|\$\{(?!\w+:?[-=+][^{}$]+\})[^{}]*\}|\$[A-Z_][A-Z0-9_]*|\$env:\w+|\$[\d@*#]|%\w+%|\{(?:env|file|input):[^{}]*\}|\{\{[^{}]*\}\})"
_PATH = r"(?:~|\.\.?|/(?:Users|home|etc|var|opt|usr|run|tmp|private|Library|Applications|Volumes|mnt|srv|root|dev|snap|System))/[^\0\n]*|[A-Za-z]:\\[^\0\n]*"
_REFERENCE = re.compile(rf"(?:(?i:bearer|basic|token)\s+)?{_REF}(?:[:/@._-]?{_REF})*|\$\(.*|`.*|<[^<>]*>|{_PATH}|\w[\w+.-]*://.*|sha\d+[-:][\w+/=]{{20,}}|([xX*.•_-])\1{{2,}}|(?i:true|false|null|none|undefined|nil)|[=>~|]+[+-]?", re.S)
_HEADER = re.compile(r"((?:--?[\w-]+=)?)([\w-]+):\s*(\S.*)$", re.S)
_HEADER_NAME = re.compile(r"(?i)^x-|(authorization|cookie|token|secret|key|auth|password)$")
# "sk-" is also the end of words such as flask and task. In the middle of a word it is only a key when what follows is not made of words itself.
_WORDS = r"(?:[a-z]+|\d{1,4})(?:-+(?:[a-z]+|\d{1,4}))*(?![A-Za-z0-9_-])"
SECRET_PATTERNS = tuple((name, re.compile(rf"(?<![A-Za-z0-9]){p.pattern}|{p.pattern.partition('-')[0]}-(?!{_WORDS}){p.pattern.partition('-')[2]}") if p.pattern.startswith(("sk-", "xai-")) else p) for name, p in _PATTERNS)
_EXTRA = (
    re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\b(?:xox[abprs]-|github_pat_|glpat-|npm_|hf_|lin_api_|nc_pat_|AIza|sbp_|dop_v1_|figd_|ntn_|secret_)[A-Za-z0-9_-]{12,}"),
    re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"),
)


SHAPES = (*(p for _, p in SECRET_PATTERNS), *_EXTRA)          # the last one, a password inside an address, is common in examples


def sensitive_name(name: str) -> bool:
    return bool(_SENSITIVE_NAME.search(name) or _SAYS_IT.search(name))


def is_reference(value: str) -> bool:
    """Whether this only points to a key. A password can begin with $, ~ or / too, so only a complete reference counts."""
    return not value.strip() or bool(_REFERENCE.fullmatch(value.strip()))


def says_it(name: str, value: str) -> bool:
    """Whether the name alone makes this value a key, however short or plain it is."""
    return bool(_SAYS_IT.search(name)) and not _NOT_ONE.search(name) and not is_reference(value)


def header(arg: str) -> tuple[str, str] | None:
    """For an argument that is a header with a key in it, such as `X-Api-Key: value`: its name, with the option it can stand behind, and the value."""
    m = _HEADER.match(arg)
    return (m[1] + m[2], m[3]) if m and _HEADER_NAME.search(m[2]) else None


def in_header(name: str, value: str) -> str | None:
    """The key in a header of a server's settings, however short it is, without the word in front of it, as in `Bearer 4821`."""
    if not (sensitive_name(name) or re.search(r"(?i)auth", name)) or is_reference(value):
        return None
    return re.sub(r"(?i)^(?:bearer|basic|token|digest|apikey)\s+", "", value.strip()) or None


def looks_secret(value: str) -> bool:
    """Known token shapes, or a long random-looking string that is not a path, URL, package or flag."""
    if any(p.search(value) for _, p in SECRET_PATTERNS) or any(p.search(value) for p in _EXTRA):
        return True
    if len(value) < 24 or re.search(r"[\s/\\@]", value) or value.startswith("-"):
        return False
    if not (re.search(r"\d", value) and re.search(r"[A-Za-z]", value)):
        return False
    counts = [value.count(c) / len(value) for c in set(value)]
    return -sum(p * math.log2(p) for p in counts) > 3.6


def safe_url(url: str) -> str:
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return MASK
    path = "/".join(MASK if looks_secret(p) else p for p in parts.path.split("/"))
    return f"{parts.scheme}://{host}{port}{path}" + (f"?{MASK}" if parts.query else "")


def without_keys(url: str) -> str:
    """An address without the parts that can hold a key: who signs in, and everything after the path."""
    return re.sub(r"(?<=://)[^/@\s]*@|[?#].*$", "", url)


def sign_in(before: str, arg: str) -> str | None:
    """The password in `-u name:password`, as curl takes it, also when it is one word: `--user=name:password`."""
    if one := re.match(r"(--(?:proxy-)?user=|-u=?)(?=[^:\s/]*:(?!//))", arg):
        before, arg = "-u", arg[one.end():]
    name, colon, value = arg.partition(":")
    return value if before in ("-u", "--user", "--proxy-user") and colon and value and not re.fullmatch(r"\d+:\d+", arg) and not is_reference(value) else None          # 1000:1000 says who, not with which password


def safe_args(args: list[Any]) -> list[str]:
    out, hide_next, before = [], False, ""
    for arg in map(str, args):
        last, before = before, arg
        if hide_next:
            out.append(MASK)
            hide_next = False
            continue
        if sign_in(last, arg):
            out.append(f"{arg.partition(':')[0]}:{MASK}")
            continue
        if found := header(arg):                         # before anything else, because a key can have = signs in it
            out.append(f"{found[0]}: {MASK}")
            continue
        name, eq, value = arg.partition("=")
        if re.match(r"^--?[A-Za-z]", arg) and sensitive_name(name.lstrip("-")):
            out.append(f"{name}={MASK}" if eq else name)
            hide_next = not eq
        elif eq and (sensitive_name(name) or looks_secret(value)) and "://" not in name:
            out.append(f"{name}={MASK}")
        elif "://" in arg:                               # also behind an option, as in --url=https://…
            cleaned = _URL.sub(lambda m: safe_url(m[0]), arg)
            out.append(VAULT.scrub(hide_words(cleaned) if " " in arg else cleaned))          # a whole command can have a header or password behind the address
        elif " " in arg:                                 # a command inside an argument
            out.append(hide(arg))
        else:
            out.append(MASK if looks_secret(arg) else VAULT.scrub(arg))
    return out


# ------------------------------------------------------------------ keys in a text, by where they stand
ASSIGNED = re.compile(r"""(?m)^[ \t]*(?:export[ \t]+|set[ \t]+(?:-\w+[ \t]+)*)?["']?([\w.:/@-]+)["']?[ \t]*[=:][ \t]*(?:"((?:[^"\\\n]|\\.)+)"|'([^'\n]+)'|([^\s"',;#]+))""")
INSIDE = re.compile(r"""(?<![\w.:/@-])([\w.:/@-]+)["']?[ \t]*[=:][ \t]*(?=(?:"((?:[^"\\\n]|\\.)+)"|'([^'\n]+)'|([^\s"',;#\\]+)))""")
_LINE = re.compile(r"""(?m)^[ \t]*(?:export[ \t]+)?([\w.-]+)[ \t]*=[ \t]*([^\s"'#][^\n]*?)(?=[ \t]+#|[ \t]*$)""")          # in an .env file a value goes on to the end of the line
_PAIR = re.compile(r"""["'](--?[A-Za-z][\w-]*)["']\s*,\s*(?:"((?:[^"\\\n]|\\.)+)"|'([^'\n]+)'|(\d[\d.]*))""")          # ["--password", "4821"]
_ITEMS = re.compile(r"""(?m)^[ \t]*-[ \t]+["']?(--?[A-Za-z][\w-]*)["']?[ \t]*\n[ \t]*-[ \t]+(?:"((?:[^"\\\n]|\\.)+)"|'([^'\n]+)'|([^\s"'#]+))""")          # the same as a list in YAML
_NEXT_LINE = re.compile(r'''"([\w.:/@-]+)"[ \t]*:[ \t]*\n\s*"((?:[^"\\\n]|\\.)+)"(?!\s*:)''')          # "password":, and the value on the line below
_FOLDED = re.compile(r"""(?m)^([ \t]*)(?:-[ \t]+)?["']?([\w.-]+)["']?:[ \t]*[|>][-+\d]{0,2}[ \t]*(?:#[^\n]*)?\n((?:\1[ \t]+\S[^\n]*(?:\n|\Z)|[ \t]*\n)+)""")          # password: | in YAML, with the value in the lines below
_OPTION = re.compile(r"""(?<![\w-])(--?[A-Za-z][\w-]*)[ \t]+(?:"((?:[^"\\\n]|\\.)+)"|'([^'\n]+)'|([^\s"'`;|&<>()\\,-][^\s"'`;|&<>()\\,]*))""")          # --password 4821
_SCHEME = re.compile(r"""(?i)(authorization)\\?["']?[ \t]*[:=,][ \t]*\\?["']?(?:bearer|basic|token)[ \t]+([^\s"'\\,;]+)""")
_HEADER_OPTION = re.compile(r"""(?:-H|--header)[ \t=]*["']?([\w-]+):[ \t]*([^"'\n]+)""")
# alice:4821 behind an option for signing in, and sid=4821 behind the one for cookies.
_SIGN_IN = re.compile(r"""(?<![\w-])(?:(?:--(?:proxy-)?user|--auth|--basic-auth|--basic|-a)(?:[ \t]+|=)|-u[ \t]*=?)(?:\\?["'])?((?:[^\s:"'`=/@$-][^\s:"'`=/]*)?):(?!//)((?:(?!\\["'])[^\s"'`;|&<>()])+)""")
_COOKIE = re.compile(r"""(?<![\w-])(?:--cookie|-b)[ \t=]+(?:\\?"((?:(?!\\?")[^\n])+)|'([^'\n]+)|([^\s"'\\;|&]+))""")
_ACCOUNTS = re.compile(r"(?i)\b(docker|podman|nerdctl|buildah|kubectl|compose|run|exec|chroot|setpriv|gosu|su-exec)\b")          # there 1000:1000 says who, and not with which password
_ALSO = re.compile(r"(?i)-(auth|authorization|cookies?|bearer|pat|dsn|key)$")          # not --max-tokens or --tokenizer
_NAMED = re.compile(r"""(?<![\w-])(--?[A-Za-z][\w-]*)(?:[ \t]+|=)("[^"\n]*"|'[^'\n]*'|[^\s"'`;|&<>()-][^\s"'`;|&<>()]*)""")
_URL = re.compile(r"""(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,40}://[^\s"'`<>\\]+""")
_IN_URL = re.compile(r"[?&;#]([^=&;#?]+)=([^&;#]*)")
_URL_KEY = re.compile(r"(?i)x-amz-\w+(-token)?|sig(nature)?|sign|code|auth|access|jwt|sid|session|credential|key|pat|k|t")
BLOCK = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?:(?:(?!-----).){0,400}?[A-Za-z0-9+/=]{16}(?:(?!-----).){0,20000}-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|(?:(?:\\n|\s){1,4}[A-Za-z0-9+/=]{16,}){1,2000})", re.S)
# Words that examples, labels and lists of types are made of.
_TALK = frozenset("a an the your enter example sample placeholder password passwd passphrase pass pwd token secret api key here change changeme string str bytes boolean integer number object array any required optional "
                  "forgot reset invalid missing wrong new current confirm for db database user username auth access client insert replace todo redacted private credentials credential postgres root admin".split())
_DUMMY = re.compile(r"(?i)your|example|sample|placeholder|change|dummy|test|fake|demo|secret|pass|token|key|here|value|xxx|foo|bar|abc|\.\.\.|…")          # what is in an example that says that it is one
_LOUD = re.compile(r"[A-Z][A-Z0-9_]*")          # DB_PASSWORD: a setting that was filled in, also in the middle of an explanation or a program
_TYPES = frozenset("string str bytes boolean integer number object array any required optional redacted changeme".split())


def is_talk(value: str) -> bool:
    return not re.search(r"\d", value) and set(re.findall(r"[a-z]+", value.lower())) <= _TALK


def _example(name: str, value: str, code: bool) -> bool:
    """In files that came with a skill: `"password": "Password"`, `your-api-key`, or a line of text for a screen."""
    if re.search(r"\d", value):
        return False
    words = re.findall(r"[a-z]+", value.lower())
    plain = "".join(words)
    if plain in _TYPES or plain and plain in re.sub(r"[^a-z]", "", name.lower()) or len(words) > 1 and set(words) <= _TALK or len(words) > 2 and set(words) & {"your", "enter", "password", "token", "secret", "key"}:
        return True
    return code and (not words or set(words) <= _TALK or bool(re.search(r"\{|%s", value)) or bool(re.search(r"\s", value)) and not (_LOUD.fullmatch(name) and not _DUMMY.search(value)))


def in_urls(text: str, *, long: int = 0) -> Iterator[tuple[int, int, str]]:
    """(start, end, name) of every key inside an address, as it is written there. With `long`, any value of at least that length in the part behind the ? counts too."""
    for url in _URL.finditer(text):
        start = url.start() + url[0].index("://") + 3
        rest = text[start:url.end()]
        place = re.match(r"[^/?#]*", rest)[0]            # type: ignore[index]
        who = place.rpartition("@")[0]
        user, colon, password = who.partition(":")
        if password and not is_reference(password):
            yield start + len(user) + 1, start + len(who), "password"
        elif who and not colon and not is_reference(who) and (looks_secret(who) or len(who) >= 20):
            yield start, start + len(who), "a key in an address"
        for m in _IN_URL.finditer(rest, len(place)):
            name, value = unquote(m[1]), unquote_plus(m[2])
            if not is_reference(value) and (sensitive_name(name) or looks_secret(value) or len(value) >= 8 and _URL_KEY.fullmatch(name) or long and len(value) >= long):
                yield start + m.start(2), start + m.end(2), name
        at = start + len(place)
        for part in re.match(r"[^?#]*", rest[len(place):])[0].split("/"):          # type: ignore[index]
            if looks_secret(part):
                yield at, at + len(part), "a key in an address"
            at += len(part) + 1


def spots(text: str, *, own: bool = False, prose: bool = False, code: bool = False, env: bool = False) -> list[tuple[int, int, str]]:
    """Where a key stands because of the name in front of it, whatever it looks like: (start, end, name), in order and never overlapping.
    `own` is for the person's own settings, where nothing is taken for an example. In program code a value has to be in quotes, and in prose it has to look the part."""
    own = own and not prose
    found, addresses = [], [m.span() for m in _URL.finditer(text)]

    def add(name: str, value: str, start: int, bare: bool) -> None:
        if not _SAYS_IT.search(name):
            return
        if bare and re.compile(r"<[^<>\n]*>|`[^`\n]*`").match(text, start):          # an example or a command with spaces in it
            return
        if bare:                                          # {"password": 4821} ends with a bracket that is not part of it
            while value and value[-1] in "}])" and value.count(value[-1]) > value.count("{[("["}])".index(value[-1])]):
                value = value[:-1]
            if code and not re.fullmatch(r"\d[\d.]{3,}", value):
                return
        if not says_it(name, value) or any(a <= start < b for a, b in addresses):
            return
        if (m := re.fullmatch(r"\$([a-z_]\w*)", value)) and (len(re.findall(rf"\$\{{?{m[1]}\b", text)) > 1 or re.search(rf"(?<![\w$]){m[1]}\b", text)):
            return                                        # a variable of this very script
        loud = _LOUD.fullmatch(name) and not _DUMMY.search(value)
        if not own and (_example(name, value, code) or prose and (len(value) < 4 or not loud and (not re.search(r"\d", value) or bool(re.search(r"\s", value))))):
            return
        found.append((start, start + len(value), name.lstrip("-")))
    for pattern in (ASSIGNED, INSIDE, _PAIR, _ITEMS, _OPTION, *((_LINE,) if env else ())):
        for m in pattern.finditer(text):
            n = next(n for n in range(2, pattern.groups + 1) if m[n])
            if pattern in (_PAIR, _ITEMS, _OPTION) and m[n].startswith("-"):
                continue
            add(m[1], m[n], m.start(n), n == pattern.groups and pattern is not _LINE)
    for m in _NEXT_LINE.finditer(text):
        add(m[1], m[2], m.start(2), False)
    for m in _FOLDED.finditer(text) if not code else ():
        value = m[3].strip()
        add(m[2], value, m.start(3) + m[3].index(value), False)
    for m in [*_SCHEME.finditer(text), *(m for m in _HEADER_OPTION.finditer(text) if _HEADER_NAME.search(m[1]))]:
        value = m[2].strip()
        if not is_reference(value) and not re.search(r"[{$]", value) and (own or not is_talk(value)) and (not prose or re.search(r"\d", value)):
            scheme = re.match(r"(?i)(?:bearer|basic|token)\s+", value)
            found.append((m.start(2) + (scheme.end() if scheme else 0), m.start(2) + len(value), m[1]))
    for m in _SIGN_IN.finditer(text):
        name, value = m[1], m[2]
        who = (name.isdigit() or not name) and value.isdigit() and _ACCOUNTS.search(text[text.rfind("\n", 0, m.start()) + 1:m.start()])
        if not is_reference(value) and name != value and not who and not (m[0].startswith("-a") and (value.isdigit() or "@" in name or not name)) and (own or not _example("password", value, code)):          # -u 1000:1000 and node:node say who
            found.append((m.start(2), m.end(2), "password"))
    for m in _COOKIE.finditer(text):
        if not (m[0].startswith("--cookie") or re.search(r"\b(curl|http|wget)\b", text[text.rfind("\n", 0, m.start()) + 1:m.start()])):          # -b means many things
            continue
        for one in re.finditer(r"([\w.-]+)=([^\s;]+)", m[m.lastindex or 0]):
            if not is_reference(one[2]) and (own or not _example("cookie", one[2], False)):
                found.append((m.start(m.lastindex or 0) + one.start(2), m.start(m.lastindex or 0) + one.end(2), f"cookie {one[1]}"))
    for start, stop, name in in_urls(text):
        value = text[start:stop]
        if own or looks_secret(value) or not is_talk(value) and (not prose or re.search(r"\d", value)):
            found.append((start, stop, name))
    out: list[tuple[int, int, str]] = []
    for spot in sorted(found, key=lambda s: (s[0], -s[1])):
        if spot[1] > spot[0] and (not out or spot[0] >= out[-1][1]):
            out.append(spot)
    return out


CONFIG = frozenset({".json", ".jsonc", ".json5", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".config", ".properties", ".env", ".sh", ".bash", ".zsh", ".fish", ".ps1", ".command", ".service", ".netrc", ".npmrc", ""})
_PROSE = frozenset({".md", ".mdx", ".markdown", ".txt", ".rst"})


def way(name: str) -> dict[str, bool]:
    """How to look for keys in a file of this name. A password in a script is written another way than one in settings or in an explanation."""
    suffix = "." + name.rpartition(".")[2].lower() if "." in name.lstrip(".") else ""
    env = name.startswith(".env")
    prose = suffix in _PROSE and not env
    return {"own": env and not re.search(r"example|sample|template|dist", name), "prose": prose, "env": env, "code": not (prose or env or suffix in CONFIG)}


def hide_words(text: str) -> str:
    """The same for a command or a line some program said: also a word that only looks like a key."""
    text = hide(text)
    for m in reversed(list(_NAMED.finditer(text))):          # --auth or --cookie says less than --password, but in a command it still says enough
        if _ALSO.search(m[1]) and (MASK not in m[2] or "cookie" in m[1].lower()) and not is_reference(m[2].strip("\"'")):
            text = text[:m.start(2)] + MASK + text[m.end(2):]
    return " ".join(MASK if looks_secret(word.strip("\"'(),;")) else word for word in text.split(" "))


def hide(text: str, **how: bool) -> str:
    """A text to show or to write in a log: private keys, and every value whose name says it is one, are blanked, and then everything the panel knows."""
    text = BLOCK.sub(MASK, text)
    for start, stop, _ in reversed(spots(text, **(how or {"own": True}))):
        text = text[:start] + MASK + text[stop:]
    return VAULT.scrub(text)


def about(text: Any) -> str:
    """What something says about itself, to show: an explanation, where a password can still be written out."""
    return hide(str(text or ""), prose=True)


def table(value: Any) -> dict[str, Any]:
    """A settings file can hold anything where a table should be, and one mistake must not stop the rest."""
    return dict(value) if isinstance(value, dict) else {}


def rows(value: Any) -> list[Any]:
    return list(value) if isinstance(value, list) else [] if value in (None, "", {}) else [value]


class Vault:
    """Remembers secret values in memory only, so they can be blanked wherever they turn up."""

    def __init__(self) -> None:
        self.values: dict[str, str] = {}          # secret value: the name it was found under
        self._lock = threading.Lock()

    def learn(self, name: str, value: Any, *, always: bool = False) -> None:
        if not isinstance(value, str) or len(value) < 6:
            return
        if re.fullmatch(r"\$\w+", value) or is_reference(value) and ("://" not in value or value.startswith("op://")):
            return  # a reference such as ${TOKEN}, not a value
        if always or sensitive_name(name) or looks_secret(value):
            with self._lock:
                self.values.setdefault(value, name)
                if " " in value:  # "Bearer abc": also hide the part after the scheme
                    for part in value.split():
                        if len(part) >= 12:
                            self.values.setdefault(part, name)

    def learn_entry(self, entry: Any) -> None:
        if not isinstance(entry, dict):                     # a mistake in the settings file
            return
        for key in ("env", "environment"):
            for name, value in table(entry.get(key)).items():
                self.learn(name, value)
        for key in ("headers", "http_headers"):
            for name, value in table(entry.get(key)).items():
                self.learn(name, value, always=sensitive_name(name) or name.lower().startswith("x-"))
        command = entry.get("command")
        args = [str(a) for a in [*(command if isinstance(command, list) else []), *rows(entry.get("args"))]]
        for before, arg in zip(["", *args], args):
            name, eq, value = arg.partition("=")
            if eq:
                self.learn(name, value)
            self.learn(before.lstrip("-") if before.startswith("-") and "=" not in before else "", arg)
            if found := header(arg):
                self.learn(found[0], found[1], always=True)
            self.learn("password", sign_in(before, arg))
            for start, stop, what in in_urls(arg, long=12):
                self.learn(what, arg[start:stop], always=True)
        for key in ("url", "serverUrl", "httpUrl"):
            for start, stop, what in in_urls(str(entry.get(key) or ""), long=12):          # as it is written, which can differ from what it stands for
                self.learn(what, str(entry[key])[start:stop], always=True)
            try:
                parts = urlsplit(str(entry.get(key) or ""))
                for name, value in parse_qsl(parts.query):
                    self.learn(name, value, always=len(value) >= 12)
                self.learn("password", parts.password or "")
                for segment in parts.path.split("/"):
                    self.learn("", segment)
            except (ValueError, TypeError):
                pass

    def scrub(self, text: str) -> str:
        with self._lock:
            values = sorted(self.values, key=len, reverse=True)
        for value in values:
            text = text.replace(value, MASK)
        text = BLOCK.sub(MASK, text)
        for _, pattern in SECRET_PATTERNS:
            text = pattern.sub(MASK, text)
        for pattern in _EXTRA:
            text = pattern.sub(MASK, text)
        return text

    def scrub_data(self, data: Any) -> Any:
        if isinstance(data, str):
            return self.scrub(data)
        if isinstance(data, list):
            return [self.scrub_data(v) for v in data]
        if isinstance(data, dict):
            return {k: self.scrub_data(v) for k, v in data.items()}
        return data


VAULT = Vault()
