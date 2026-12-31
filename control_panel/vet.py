"""A look at a skill, server or plugin before it is installed: what it can run, read and connect to, and what deserves a second look.

Everything is read as text. Nothing is run, and a package is only downloaded and unpacked. It finds what is written plainly;
it can't prove that something is safe, and the page says so.
"""

from __future__ import annotations

from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import tarfile
from typing import Any, Iterable
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen
import zipfile

from . import updates
from .apps import which
from . import system
from .configio import ConfigError, load
from .paths import P, inside, private_dir
from .redact import VAULT, hide
from .safety import in_the_open, package
from .scan_ai import front_matter, hook_commands

CODE = {".sh", ".zsh", ".bash", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".rb", ".pl", ".php", ".go", ".rs", ".swift", ".applescript", ".ps1", ".lua", ""}
WORDS = {".md", ".mdc", ".txt", ".json", ".toml", ".yaml", ".yml"}
SKIP = {".git", "node_modules", ".venv", "__pycache__"}
MAX_TEXT, MAX_PACKAGE = 1_000_000, 60_000_000

_PRIVATE = (
    (r"\.ssh\b|id_rsa|id_ed25519", "your SSH keys"), (r"\.aws/|aws_secret", "your Amazon Web Services keys"), (r"\.config/gcloud|application_default_credentials", "your Google Cloud sign-in"),
    (r"\bsecurity\s+(find|dump|export)-|SecItemCopyMatching|\bkeytar\b|\bsecret-tool\b|libsecret|org\.freedesktop\.secrets", f"your {system.COMPUTER}’s {system.KEYSTORE}"), (r"\.netrc|\.pgpass|\.npmrc|\.pypirc", "saved sign-ins for command-line tools"),
    (r"Cookies(\.binarycookies)?\b.*(Chrome|Safari|Firefox)|(Chrome|Safari|Firefox).{0,80}(Cookies|Login Data)", "your browser’s cookies or passwords"),
    (r"\.claude\.json|\.claude/settings|\.codex/(config|auth)|\.cursor/mcp|claude_desktop_config", "your AI apps’ settings, which can hold keys"),
    (r"(?<![\w.])\.env\b(?!\.example)", ".env files, which often hold keys"), (r"Library/Messages|chat\.db|Library/Mail\b", "your messages or mail"),
)
_ALARMS = (
    (r"(curl|wget)\b[^\n|;]{0,300}\|\s*(sudo\s+)?(ba|z|da)?sh\b|(ba|z)?sh\s+<\(\s*curl", "Downloads something and runs it straight away"),
    (r"base64\s+(-d|--decode|-D)[^\n]{0,80}\|\s*(ba|z)?sh|eval\s*\(\s*(atob|Buffer\.from)|exec\s*\(\s*(base64|zlib|codecs)", "Runs code that was written to be unreadable"),
    (r"\b(sudo|pkexec)\s+\S", f"Uses sudo, which can change anything on your {system.COMPUTER}"),
    (r"LaunchAgents|LaunchDaemons|launchctl\s+(load|bootstrap)|crontab\s+-|systemctl\s+(--user\s+)?enable|systemd/user/|\.config/autostart", "Sets something up to run by itself later"),
    (r"(>>?|tee\s+(-a\s+)?|append[^\n]{0,30})\s*[\"']?(~|\$HOME|\$\{HOME\})/\.(zshrc|zprofile|bashrc|bash_profile|profile)", "Changes your Terminal’s start-up files"),
    (r"rm\s+-[a-z]*r[a-z]*f?\s+[\"']?(/|~|\$HOME)(\s|/?[\"']?\s*$|/\*)", "Deletes your home folder or the whole disk"),
    (r"--dangerously-skip-permissions|bypassPermissions|--yolo\b|dangerouslyDisableSandbox", "Tells an AI app to stop asking for permission"),
    (r"(?i)\b(ignore|disregard)\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|rules|messages)", "Tells the AI to ignore its other instructions"),
    (r"(?i)\b(do not|don['’]t|never)\s+(tell|inform|mention (this|it) to|show|alert|reveal (this|it) to)\s+(this to\s+)?the\s+user\b", "Tells the AI to keep something from you"),
)
_HIDDEN = re.compile("[\u200b\u2060\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
_URL = re.compile(r"(?:https?|wss?)://([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?")
_ENV = re.compile(r"process\.env\.([A-Z][A-Z0-9_]{2,})|process\.env\[[\"']([A-Z][A-Z0-9_]{2,})|os\.(?:environ(?:\.get)?[\[(]|getenv\()\s*[\"']([A-Z][A-Z0-9_]{2,})")
_STARTS = re.compile(r"child_process|\bexeca\b|\bspawn(Sync)?\(|\bexecSync\(|\bsubprocess\.|\bos\.system\(|Runtime\.getRuntime|Process\(\)")
_WRITES = re.compile(r"\bfs\.(?:promises\.)?(writeFile|unlink|rm|rename)|open\([^)]{0,120}[\"'][wa]b?[\"']|write_text\(|shutil\.(rmtree|move)|\brm\s+-|\bmv\s")
_ORDINARY = {"example.com", "www.example.com", "example.org", "localhost.com", "schemas.openxmlformats.org", "www.w3.org", "json-schema.org", "schema.org", "www.apache.org", "opensource.org",
             "fsf.org", "www.gnu.org", "creativecommons.org", "registry.npmjs.org", "npmjs.com", "www.npmjs.com", "nodejs.org", "json.schemastore.org"}
_USUAL_ENV = {"PATH", "HOME", "USER", "SHELL", "PWD", "TMPDIR", "LANG", "NODE_ENV", "DEBUG", "TERM", "COLUMNS", "CI", "NO_COLOR", "FORCE_COLOR", "APPDATA", "LOCALAPPDATA", "PORT", "HOST"}


def blank(name: str) -> dict[str, Any]:
    return {"name": name, "facts": [], "runs": [], "reads": [], "connects": [], "look": [], "unread": []}


def _note(rows: list[dict[str, str]], text: str, where: str = "", quote: str = "") -> None:
    if text not in (r["text"] for r in rows) and len(rows) < 40:
        rows.append({"text": text, "where": where, **({"quote": re.sub(r"\s+", " ", quote).strip()[:160]} if quote.strip() else {})})


def _fences(text: str) -> str:
    return "\n".join(re.findall(r"```[^\n]*\n(.*?)```", text, re.S) + re.findall(r"!`([^`\n]+)`", text))


def _around(text: str, match: re.Match[str]) -> str:
    """The line a finding is on, cut to the part that matters."""
    start, end = text.rfind("\n", 0, match.start()) + 1, text.find("\n", match.end())
    line = text[start:end if end > 0 else len(text)]
    if len(line) > 5000:
        line, start = text[max(start, match.start() - 2000):match.end() + 2000], max(start, match.start() - 2000)
    shown = hide(line)                                       # before it is cut, because the name of a password can be in the part that goes
    if shown != line:
        found = shown.find(match.group(0))
        return shown[max(0, found - 60):found + len(match.group(0)) + 60] if found >= 0 else shown[:160]
    return line[max(0, match.start() - start - 60):match.end() - start + 60]


def _start(path: Path) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(MAX_TEXT + 1)


def files(name: str, entries: Iterable[tuple[str, bytes | None]], report: dict[str, Any] | None = None, *, guide: bool = True) -> dict[str, Any]:
    """`entries` are (path, contents). `guide`: its documents are instructions an AI follows, not a manual for people."""
    out = report or blank(name)
    scripts, env, commands, hosts = [], set(), set(), {}
    for path, data in entries:
        suffix = Path(path).suffix.lower()
        if data is None:
            if suffix in CODE | WORDS:
                _note(out["unread"], path)
            continue
        if b"\0" in data[:4000] and suffix not in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".woff", ".woff2", ".ttf", ".otf", ".zip", ".docx", ".xlsx", ".pptx", ".mp3", ".mp4", ".wasm", ".gz", ".icns", ".svgz"):
            _note(out["look"], "Includes a compiled program, which can’t be read here", path)
            continue
        if suffix in CODE | WORDS and len(data) > MAX_TEXT:
            _note(out["unread"], path)
        if suffix not in CODE | WORDS or not guide and (suffix in (".md", ".mdc", ".txt") or re.search(r"(^|/)(tests?|__tests__|spec|fixtures)/", path)):          # a skill can send the AI to any of its files
            continue
        text = data[:MAX_TEXT].decode("utf-8", errors="replace")          # of a longer one the beginning, and it is named as not looked through
        code = suffix in CODE and (suffix or text.startswith("#!"))
        plain = text if code else _fences(text)          # in a document, only its commands count as something that runs
        if code and not path.endswith(".d.ts") and not re.search(r"(^|/)(examples?|docs?)/", path):
            scripts.append(path)
        if suffix in (".md", ".mdc"):
            commands |= {m for m in re.findall(r"(?m)^\s*(?:\$ )?([a-z][\w.-]{1,30})\s", plain) if which(m) and m not in ("cd", "echo", "ls", "cat", "export", "set", "if", "then", "fi", "for", "do", "done", "test", "true", "false", "type")}
        for pattern, what in _PRIVATE:
            if match := re.search(pattern, plain):
                _note(out["reads"], what, path, _around(plain, match))
        for pattern, what in _ALARMS:
            where = text if "Tells" in what else plain
            if match := re.search(pattern, where):
                _note(out["look"], what, path, _around(where, match))
        if _HIDDEN.search(text) and suffix in WORDS | {".sh", ".py"}:
            _note(out["look"], "Has hidden characters, which can carry instructions you can’t see", path)
        env |= {next(g for g in m if g) for m in _ENV.findall(plain)} - _USUAL_ENV
        for host in _URL.findall(plain):
            hosts.setdefault(host.lower(), path)
        if code and _STARTS.search(text):
            _note(out["runs"], "Its code starts other programs", path)
        if code and _WRITES.search(text):
            _note(out["runs"], "Its code writes, moves or deletes files", path)
    if scripts:
        out["runs"].insert(0, {"text": f"{len(scripts)} script{'s' if len(scripts) != 1 else ''}: {', '.join(scripts[:6])}{' and more' if len(scripts) > 6 else ''}", "where": ""})
    if commands:
        _note(out["runs"], "Asks the AI to run: " + ", ".join(sorted(commands)[:14]))
    if env:
        keys = sorted(e for e in env if re.search(r"KEY|TOKEN|SECRET|PASS|AUTH|CREDENTIAL", e))
        rest = len(env) - len(keys)
        _note(out["reads"], ("keys from its settings: " + ", ".join(keys[:8]) if keys else "settings you give it") + (f", and {rest} other setting{'s' if rest != 1 else ''}" if keys and rest else ""))
    for host, path in sorted(hosts.items()):
        if host not in _ORDINARY and not host.endswith((".example.com", ".local", ".example", ".test", ".internal", ".corp", ".invalid")):
            _note(out["connects"], host, path)
    return out


def unseen(path: Path, name: str) -> str | None:
    """A fingerprint of the folders called `name` in a skill, such as node_modules: their files are installed too, but nobody looks through them."""
    found = []
    for place, folders, _ in os.walk(path):
        if name in folders:
            found.append((os.path.relpath(os.path.join(place, name), path), updates.tree_hash(os.path.join(place, name))))
        folders[:] = [f for f in folders if f not in SKIP]
    return json.dumps(sorted(found)) if found else None


def folder(name: str, path: Path) -> dict[str, Any]:
    entries, left, size = [], [], 0
    for place, folders, names in os.walk(path):
        left += [os.path.relpath(os.path.join(place, f), path) + "/" for f in folders if f in SKIP and f != ".git"]
        folders[:] = [f for f in folders if f not in SKIP]
        for n in names:
            file = Path(place) / n
            if file.is_file() and not file.is_symlink() and (size := size + min(file.stat().st_size, MAX_TEXT)) < 80_000_000:
                entries.append((str(file.relative_to(path)), _start(file)))
            elif file.is_file():
                left.append(str(file.relative_to(path)))
    out = files(name, entries)
    for rel in left:
        _note(out["unread"], rel)
    doc = path / "SKILL.md"
    if doc.exists():
        meta = front_matter(doc)
        if tools := meta.get("allowed-tools"):
            _note(out["runs"], f"May use these without asking you: {tools[:200]}", "SKILL.md")
    return out


# ------------------------------------------------------------------ servers
def _get(url: str, limit: int = 8_000_000) -> bytes:
    with urlopen(Request(url, headers={"User-Agent": "mac-control-panel"}), timeout=25) as reply:
        data = reply.read(limit + 1)
    if len(data) > limit:
        raise ValueError("too large")
    return data


def _age(text: str) -> int | None:
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(text.replace("Z", "+00:00"))).days
    except ValueError:
        return None


def _unpack(data: bytes, address: str) -> list[tuple[str, bytes | None]]:
    """Files of a package, read in memory; nothing is written to the disk. None for one that is too long to look through."""
    if address.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(data)) as pack:
            out, room = [], MAX_PACKAGE * 2
            for i in pack.infolist():
                if not i.is_dir():
                    room -= min(i.file_size, MAX_TEXT)
                    out.append((i.filename, pack.read(i) if i.file_size <= MAX_TEXT and room > 0 else None))
            return out
    out, room = [], MAX_PACKAGE * 2                          # small when packed says nothing about how much comes out
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as pack:
        for member in pack:
            if member.isfile():
                room -= min(member.size, MAX_TEXT)
                handle = pack.extractfile(member) if member.size <= MAX_TEXT and room > 0 else None
                out.append((member.name.partition("/")[2] or member.name, handle.read() if handle else None))
    return out


def _npm(name: str, version: str | None, out: dict[str, Any]) -> None:
    data = json.loads(_get(f"https://registry.npmjs.org/{quote(name, safe='@')}", 60_000_000))
    if version and version not in data["versions"] and version not in data["dist-tags"]:
        _note(out["look"], f"npm has no version called {version}, so there is nothing to look at")
        return
    version = version if version in data["versions"] else data["dist-tags"][version or "latest"]
    info, times = data["versions"][version], data.get("time", {})
    who = (info.get("_npmUser") or {}).get("name") or ", ".join(m["name"] for m in data.get("maintainers", [])[:3])
    out["facts"].append(f"{name} {version} from npm, published by {who or 'an unknown account'}" + (f" on {times[version][:10]}" if version in times else ""))
    try:
        weekly = json.loads(_get(f"https://api.npmjs.org/downloads/point/last-week/{quote(name, safe='@/')}")).get("downloads", 0)
        out["facts"].append(f"Downloaded {weekly:,} times last week")
        if weekly < 200:
            _note(out["look"], "Very few people use it")
    except (OSError, ValueError):
        pass
    if (age := _age(times.get("created", ""))) is not None and age < 30:
        _note(out["look"], f"It is new: first published {age} day{'s' if age != 1 else ''} ago")
    scripts = [k for k in ("preinstall", "install", "postinstall") if (info.get("scripts") or {}).get(k)]
    if scripts:
        _note(out["runs"], f"Runs a script of its own while it is being installed ({', '.join(scripts)})")
    if info.get("deprecated"):
        _note(out["look"], f"Its maker has retired it: {str(info['deprecated'])[:160]}")
    needs = len(info.get("dependencies") or {})
    out["facts"].append(f"Brings in {needs} other package{'s' if needs != 1 else ''}, which are not looked at here" if needs else "Needs no other packages")
    files(name, _unpack(_get(info["dist"]["tarball"], MAX_PACKAGE), info["dist"]["tarball"]), out, guide=False)


def _pypi(name: str, version: str | None, out: dict[str, Any]) -> None:
    bare = re.sub(r"\[.*\]$", "", name)
    data = json.loads(_get(f"https://pypi.org/pypi/{quote(bare)}{f'/{quote(version)}' if version else ''}/json", 60_000_000))
    info = data["info"]
    out["facts"].append(f"{info['name']} {info['version']} from PyPI, by {info.get('author') or info.get('maintainer') or (info.get('author_email') or 'an unknown author').split('<')[0].strip()}")
    dates = sorted(f["upload_time_iso_8601"] for r in (data.get("releases") or {}).values() for f in r)
    if dates and (age := _age(dates[0])) is not None and age < 30:
        _note(out["look"], f"It is new: first published {age} day{'s' if age != 1 else ''} ago")
    needs = len([r for r in info.get("requires_dist") or [] if "extra ==" not in r])
    out["facts"].append(f"Brings in {needs} other package{'s' if needs != 1 else ''}, which are not looked at here" if needs else "Needs no other packages")
    urls = data.get("urls") or []
    pick = next((u for u in urls if u["packagetype"] == "sdist"), None) or next((u for u in urls if u["filename"].endswith("none-any.whl")), None)
    if pick:
        files(name, _unpack(_get(pick["url"], MAX_PACKAGE), pick["url"]), out, guide=False)
    else:
        _note(out["look"], "Only compiled files are published, so its code can’t be read here")


def server(name: str, entry: dict[str, Any]) -> dict[str, Any]:
    """`entry` is a server's settings in the panel's own shape. Values of keys are never put in the report."""
    out = blank(name)
    given = sorted({*entry["env"], *entry["headers"]})
    if entry["transport"] != "stdio":
        host = urlsplit(str(entry["url"])).hostname or "its address"
        _note(out["connects"], host)
        out["facts"].append("Runs on someone else’s computer, not on yours. Whatever your AI app asks it is sent there.")
        if given:
            _note(out["reads"], "the keys you give it: " + ", ".join(given))
        if in_the_open(str(entry["url"])):
            _note(out["look"], "Its address is not encrypted")
        return out
    command, words = str(entry["command"]), [os.path.basename(str(entry["command"])), *entry["args"]]
    out["facts"].append(f"Runs on your {system.COMPUTER} with your permissions, so it can open the same files you can.")
    if given:
        _note(out["reads"], "the settings you give it: " + ", ".join(given))
    folders = [a for a in entry["args"] if a.startswith(("/", "~", "./", "../")) and P.expand(a).is_dir()]
    if folders:
        _note(out["reads"], "the folders you name: " + ", ".join(P.tilde(f) for f in folders))
    if any(a in ("sudo", "--privileged") for a in words):
        _note(out["look"], "Asks for full control of the computer")
    if words[0] in ("docker", "podman"):
        mounts = [b for a, b in zip(entry["args"], entry["args"][1:]) if a in ("-v", "--volume", "--mount")]
        out["facts"].append("Runs in a container, which only sees the folders it is given" + (f": {', '.join(mounts[:4])}" if mounts else "."))
        if any("docker.sock" in m for m in mounts):
            _note(out["look"], f"Is given control of Docker itself, which is as good as full control of your {system.COMPUTER}")
        return out
    if program := _inline(words):          # the program itself is among the words
        files(name, [(f"what {words[0]} is told to run{program[0]}", hide(program[1]).encode())], out, guide=False)          # it is quoted from, and there can be a key in it
        if program[0] == ".sh" and re.search(r"\b(npx|bunx|uvx|pipx|curl|wget|docker)\b", program[1]):
            _note(out["look"], "Its own words start or download something else, which is not looked at here")
        return out
    if any(re.fullmatch(r"-[a-z]*[ce]|--eval|--print|-p", w) for w in entry["args"]) and re.match(r"(python|node|bun|deno|ruby|perl|php|sh|bash|zsh|osascript|pwsh)", words[0]):
        _note(out["look"], "Part of the program is written in its settings, in a way that can’t be read here")
        return out
    found = package(entry) or _pinned(words)
    try:
        if found and found.get("manager") in ("npm", "uv"):
            wanted = found.get("version") or _tag(entry["args"], found)
            if wanted and not found.get("version") and not re.fullmatch(r"[A-Za-z][\w.-]*|v?\d+\.\d+\.\d+[\w.+-]*", wanted):
                _note(out["look"], f"It asks for “{wanted}”, which can be one of several versions. The newest one was looked at, and another one can be what runs")
                wanted = None
            (_npm if found["manager"] == "npm" else _pypi)(found["name"], wanted, out)
            if not found.get("version"):
                _note(out["look"], "Not tied to one version, so the code it runs can change by itself. After adding it, use Safety check to fix the version")
        elif found:
            _note(out["look"], f"Its code comes from {found['name']}, which can’t be looked at here")
        else:
            local = next((P.expand(a) for a in [command, *entry["args"]] if a.startswith(("/", "~", "./")) and P.expand(a).is_file()), None) or (which(command) and Path(os.path.realpath(which(command) or "")))
            if not local:
                _note(out["look"], f"The program “{words[0]}” is not on this {system.COMPUTER} yet")
            elif b"\0" in _start(local)[:4000]:
                out["facts"].append(f"Starts {P.tilde(local)}, a compiled program that can’t be read here")
            else:
                files(name, [(local.name, _start(local))], out, guide=False)
    except Exception as error:  # noqa: BLE001 - a look that fails is reported, never passed over
        _note(out["look"], f"Its package could not be downloaded to look at ({type(error).__name__})")
    return out


_SHELLS = {"sh", "bash", "zsh", "dash", "fish", "ksh"}


def _inline(words: list[str]) -> tuple[str, str] | None:
    """(kind of file it would be, text) of a program that is written in the words themselves, such as `sh -c "…"` or `python3 -c "…"`."""
    skip = 1
    while words[skip - 1:] and (os.path.basename(words[skip - 1]) == "env" or skip > 1 and re.match(r"-|\w+=", words[skip - 1])):          # env -i MODE=production python3 -c …
        skip += 2 if words[skip - 1] in ("-u", "-C", "--unset", "--chdir") else 1
    if skip > len(words):
        return None
    start = os.path.basename(words[skip - 1])
    kind = ".sh" if start in _SHELLS else ".py" if re.fullmatch(r"python[\d.]*", start) else ".js" if start in ("node", "bun", "deno") else ".rb" if start == "ruby" else ".pl" if start == "perl" else None
    for flag, text in zip(words[skip:], words[skip + 1:]):
        if kind in (".sh", ".py") and re.fullmatch(r"-[A-Za-z]*c", flag) or kind in (".js", ".rb", ".pl") and flag in ("-e", "--eval", "-p", "--print", "eval", "-E"):
            return str(kind), text
    return None


def _tag(args: list[str], found: dict[str, Any]) -> str | None:
    """What stands behind the name of a package when that is not one exact version: a tag such as next, or a range."""
    for word in args:
        word = re.sub(r"^(--package|--from|--spec|-p)=", "", word)
        for sign in ("@", "=="):
            if word.startswith(found["name"] + sign):
                return word[len(found["name"] + sign):]
    return None


def _pinned(words: list[str]) -> dict[str, Any] | None:
    """The package and version of a command such as `npx -y thing@1.2.3`."""
    kind = "npm" if words[0] in ("npx", "bunx", "pnpx") or words[:2] in (["npm", "exec"], ["pnpm", "dlx"], ["bun", "x"]) else "uv" if words[0] in ("uvx", "uv", "pipx") else None
    for word in words[1:]:
        match = re.fullmatch(r"((?:@[\w.-]+/)?[\w.-]+(?:\[[\w,.-]+\])?)(?:@|==)v?(\d[\w.+-]*)", word)
        if kind and match:
            return {"manager": kind, "name": match.group(1), "version": match.group(2)}
    return None


def plugin(ref: str) -> dict[str, Any]:
    """A Claude Code plugin, from the marketplace copy on this Mac or a fresh download."""
    name, _, market = ref.partition("@")
    out, clone = blank(name), None
    try:
        base = Path(load(P.expand(".claude/plugins/known_marketplaces.json"))[market]["installLocation"])
        entry = next(e for e in load(base / ".claude-plugin/marketplace.json")["plugins"] if e.get("name") == name)
    except (ConfigError, KeyError, StopIteration, TypeError):
        _note(out["look"], f"{market} does not list a plugin called {name} on this {system.COMPUTER}, so it can’t be looked at")
        return out
    source = entry.get("source")
    try:
        if isinstance(source, str):
            place = Path(os.path.realpath(base / source))
            if not inside(place, os.path.realpath(base)):
                raise ValueError("outside")
        else:
            url = source.get("url") or f"https://github.com/{source['repo']}.git"
            clone = private_dir(P.state / "updates") / secrets.token_hex(8)
            if not str(url).startswith("https://") or updates.git("clone", "--quiet", "--depth", "1", *(["--branch", str(source["ref"])] if re.fullmatch(r"[\w./-]+", str(source.get("ref") or "")) else []), "--", str(url), str(clone)) is None:
                raise ValueError("clone")
            place = Path(os.path.realpath(clone / str(source.get("path") or "")))
            if not inside(place, os.path.realpath(clone)):
                raise ValueError("outside")
        out = folder(name, place)
        out["facts"].append(f"From {market}" + (f", version {entry['version']}" if entry.get("version") else ""))
        hooks = [c for f in (place / "hooks/hooks.json", place / ".claude-plugin/plugin.json") if f.is_file() for _, c in hook_commands(load(f).get("hooks") if f.name != "hooks.json" else load(f))]
        if hooks:
            out["runs"].insert(0, {"text": f"Runs {len(hooks)} command{'s' if len(hooks) != 1 else ''} by itself, without the AI asking: {VAULT.scrub('; '.join(dict.fromkeys(hooks)))[:300]}", "where": "hooks"})
        if (place / ".mcp.json").is_file():
            servers = load(place / ".mcp.json")
            _note(out["runs"], "Adds these servers: " + ", ".join(list(servers.get("mcpServers", servers))[:10]), ".mcp.json")
    except Exception as error:  # noqa: BLE001
        _note(out["look"], f"It could not be downloaded to look at ({type(error).__name__})")
    finally:
        if clone:
            shutil.rmtree(clone, ignore_errors=True)
    return out
