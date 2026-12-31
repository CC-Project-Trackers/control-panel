"""Look after the projects on this computer: which packages are out of date, which have known security problems, and whether GitHub has newer code.

Looking never changes a project. Nothing in it is run, git is only asked questions, and only the names and versions of public packages are
sent out: to the official package lists for the newest versions, and to OSV (osv.dev), the public list of known security problems.
Updating one project is in `project_update.py`.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatchcase
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import time
from typing import Any, Callable, Iterator
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from . import guard, lockfiles, scan_tools, system
from .apps import which
from .paths import P, SF_DATALESS, private_dir, read_text, write_private
from .redact import without_keys
from .updates import version_key

OLDER = ("Desktop", "Documents", "Downloads", *(() if system.LINUX else ("Movies",)))
AWAY = {"Library", "Pictures", "Music", "Applications", "Public", "Videos", "Templates", "snap", *OLDER}
SKIP = {"node_modules", ".git", ".venv", "venv", "env", "__pycache__", "site-packages", "dist", "build", "target", "Pods", "DerivedData", "vendor", "bower_components", "coverage"}
UNTRACKED = {"node_modules", ".git", ".venv", "venv", "env", "__pycache__", "site-packages", ".next", ".turbo", ".cache", ".DS_Store"}
SAMPLES = re.compile(r"(?i)^(_*(fixtures?|tests?|testdata|test[-_]data|e2e|examples?|samples?|templates?|archived?|legacy)_*)$")
BUNDLE = (".app", ".photoslibrary", ".xcodeproj", ".bundle", ".framework", ".xcworkspace")
DEEP = 12
_OPEN_CODE = re.compile(r"(?:golang\.org/x|google\.golang\.org|go\.uber\.org|k8s\.io|sigs\.k8s\.io|go\.opentelemetry\.io|cloud\.google\.com/go|gonum\.org/v1|modernc\.org|go\.etcd\.io|go\.mongodb\.org|gopkg\.in|go\.yaml\.in|filippo\.io|gotest\.tools|honnef\.co/go|rsc\.io|mvdan\.cc|go\.starlark\.net|gorm\.io)(?:/|$)")          # places that only have public Go packages
FRESH = 12 * 3600
WORST = {"MALWARE": 5, "CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1}
LEVEL = {5: "malware", 4: "critical", 3: "high", 2: "medium", 1: "low", 0: "unknown"}


# ------------------------------------------------------------------ finding them
def older_places() -> tuple[str, ...]:
    """The folders that are only looked in when somebody asks: they can be in iCloud, and the rules can name more."""
    return tuple(dict.fromkeys((*OLDER, *guard.folders("older_folders"))))


def places(older: bool) -> list[Path]:
    try:
        disk = os.stat(P.home).st_dev                      # a disk or a server that is mounted right here is not part of the home folder
        if older:
            return [p for name in older_places() if (p := P.home / name).is_dir() and not p.is_symlink() and p.stat().st_dev == disk]
        away = AWAY | set(older_places())
        return sorted(Path(e.path) for e in os.scandir(P.home) if e.is_dir(follow_symlinks=False) and e.stat(follow_symlinks=False).st_dev == disk and not e.name.startswith(".") and e.name not in away)
    except OSError:
        return []


def find(older: bool = False) -> list[dict[str, Any]]:
    """Every git repository, and every other folder with a list of packages. Each knows its files with packages and whether it has tests."""
    with ThreadPoolExecutor(6) as pool:
        return [p for found in pool.map(lambda root: list(_walk(root, older)), places(older)) for p in found]


def dataless(entry: os.DirEntry[str]) -> bool:
    """Whether this is only in iCloud. Opening it, or listing a folder like that, would download it."""
    return bool(getattr(entry.stat(follow_symlinks=False), "st_flags", 0) & SF_DATALESS)


def _in_cloud(folder: str) -> bool:
    """Whether part of a folder is only in iCloud. Stops at the first piece."""
    stack = [folder]
    while stack:
        try:
            for e in os.scandir(stack.pop()):
                if dataless(e):
                    return True
                if e.is_dir(follow_symlinks=False):
                    stack.append(e.path)
        except OSError:
            continue
    return False


def _walk(root: Path, careful: bool = False) -> Iterator[dict[str, Any]]:
    """`careful` is for places that iCloud can empty, such as Desktop: git reads whatever it needs, and that would download a project again.
    So a project that is partly in iCloud is marked, and nobody asks git about it."""
    try:
        device = os.lstat(root).st_dev
    except OSError:
        return
    stack: list[tuple[str, dict[str, Any] | None, int, bool]] = [(str(root), None, 0, False)]
    while stack:
        folder, owner, depth, sample = stack.pop()
        try:
            entries = list(os.scandir(folder))
        except OSError:
            continue
        names = {e.name for e in entries}
        if ".git" in names:
            if os.path.isfile(f"{folder}/.git"):         # a second working copy of a repository, or a part of another one that is updated through it
                continue
            owner, sample = {"path": folder, "git": True, "files": [], "tests": set(), "cloud": careful and _in_cloud(f"{folder}/.git")}, False
            yield owner
        elif owner is None and any(lockfiles.interesting(n) for n in names):
            owner = {"path": folder, "git": False, "files": [], "tests": set(), "cloud": False}
            yield owner
        if owner:
            if careful and not owner["cloud"]:
                try:
                    owner["cloud"] = any(dataless(e) for e in entries)
                except OSError:
                    pass
            here = os.path.relpath(folder, owner["path"])
            for name in names:
                if not sample and lockfiles.interesting(name):
                    owner["files"].append((here, name))
                elif re.fullmatch(r"test_.*\.py|.*_test\.py", name):
                    owner["tests"].add((here, "py"))
                elif name.endswith("_test.go"):
                    owner["tests"].add((here, "go"))
        if depth >= DEEP:
            if careful and owner and not owner["cloud"]:
                owner["cloud"] = _in_cloud(folder)
            continue
        for e in entries:
            try:
                if not e.is_dir(follow_symlinks=False):
                    continue
                if e.name in SKIP or e.name.startswith(".") or "@v" in e.name or e.name.endswith(BUNDLE):
                    if careful and owner and not owner["cloud"] and e.name not in UNTRACKED:       # not a place for packages, but git may still keep files there
                        owner["cloud"] = _in_cloud(e.path)
                    continue
                if e.stat(follow_symlinks=False).st_dev != device:      # another disk
                    continue
                away = dataless(e)
            except OSError:
                continue
            if not away:
                stack.append((e.path, owner, depth + 1, sample or bool(owner and SAMPLES.match(e.name))))


# ------------------------------------------------------------------ asking git
_QUIET = ["--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "log.showSignature=false", "-c", "submodule.recurse=false"]
_RUNS = re.compile(r"(?i)^(filter\.|include(if)?\.|gpg\.(.+\.)?program$|diff\.external$)")
_LFS = {"filter.lfs.clean": "git-lfs clean -- %f", "filter.lfs.smudge": "git-lfs smudge -- %f", "filter.lfs.process": "git-lfs filter-process", "filter.lfs.required": "true"}          # what git-lfs itself writes there


_NO_LFS = [x for name in ("clean", "smudge", "process") for x in ("-c", f"filter.lfs.{name}=")] + ["-c", "filter.lfs.required=false"]          # it would put a changed file in its own store while git only compares


def git_env() -> dict[str, str]:
    return {**{k: v for k, v in scan_tools.env().items() if not k.startswith("GIT_")}, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/usr/bin/false", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_LFS_SKIP_SMUDGE": "1",
            "GIT_SSH_COMMAND": "ssh -oBatchMode=yes -oConnectTimeout=8 -oStrictHostKeyChecking=yes", "LC_ALL": "C"}


def _no_filters(folder: str | Path) -> list[str]:
    """Programs that git would start to compare a changed file, as somebody can have set up for all projects. Without them the file is compared as it is."""
    said = git(folder, "config", "--includes", "--name-only", "-z", "--get-regexp", r"^filter\..*\.(clean|smudge|process|required)$")
    return [x for name in dict.fromkeys((said or "").split("\0")) if name for x in ("-c", f"{name}={'false' if name.endswith('.required') else ''}")]


def git(folder: str | Path, *args: str, timeout: int = 30) -> str | None:
    if not which("git"):
        return None
    try:
        done = subprocess.run(["git", *_QUIET, *([*_no_filters(folder), *_NO_LFS] if args[:1] == ("status",) else ()), *args], cwd=str(folder), capture_output=True, text=True, errors="replace", timeout=timeout, stdin=subprocess.DEVNULL, env=git_env())
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.rstrip("\n") if done.returncode == 0 else None


def runs_things(folder: str | Path) -> bool:
    """Whether the repository's own settings make git start programs. Then it is only looked at from the outside."""
    said = git(folder, "config", "--no-includes", "--show-scope", "--list", "-z")
    if said is None:
        return True
    words = said.split("\0")
    own = [entry.partition("\n") for scope, entry in zip(words[::2], words[1::2]) if scope in ("local", "worktree")]
    return any(_RUNS.match(name) and _LFS.get(name.lower()) != value for name, _, value in own)


def address(url: str | None) -> tuple[str | None, str | None]:
    """(what it is called, the address to ask). A GitHub address is always asked over https, with the sign-in of GitHub's own tool."""
    if not url:
        return None, None
    m = re.match(r"(?:https://(?:[^@/]+@)?|ssh://git@|git@)github\.com[/:]([\w.-]+/[\w.-]+?)(?:\.git)?/?$", url)
    if m:
        return f"github.com/{m[1]}", f"https://github.com/{m[1]}.git"
    m = re.match(r"(?:https?://(?:[^@/]+@)?|ssh://(?:[^@/]+@)?|git@)([\w.-]+)(?::\d+)?[/:]([^?#\s]+?)(?:\.git)?/?(?:[?#].*)?$", url)
    return (without_keys(f"{m[1]}/{m[2]}"), None) if m else (None, None)          # other places are only named, never asked


def state(path: str, me: str | None) -> dict[str, Any]:
    """What git knows here, without going online."""
    out: dict[str, Any] = {"branch": None, "changed": None, "remote": None, "head": None, "mine": None, "closed": runs_things(path)}
    out["head"] = git(path, "rev-parse", "--verify", "-q", "HEAD") or None
    out["branch"] = git(path, "symbolic-ref", "-q", "--short", "HEAD") or None
    if not out["closed"]:
        said = git(path, "status", "--porcelain", "--ignore-submodules=dirty", timeout=60)          # a submodule has git settings of its own
        out["changed"] = None if said is None else len(said.splitlines())
    remotes = (git(path, "remote") or "").split()
    if remotes:
        name = "origin" if "origin" in remotes else remotes[0]
        out["remote"], out["ask"] = address(git(path, "config", "--get", f"remote.{name}.url"))
        out["track"] = f"refs/remotes/{name}/{out['branch']}" if out["branch"] else None
        merge = git(path, "config", "--get", f"branch.{out['branch']}.merge") if out["branch"] else None
        out["there"] = merge if merge and merge.startswith("refs/heads/") else f"refs/heads/{out['branch']}" if out["branch"] else None
    if me and out["head"]:
        out["mine"] = bool(git(path, "log", "-1", "--format=%h", "--fixed-strings", f"--author={me}", "--since=3 years ago", timeout=20))
    return out


def behind(path: str, now: dict[str, Any]) -> dict[str, Any]:
    """How far GitHub is ahead. It only asks GitHub where the branch is; nothing is fetched into the project."""
    ask, there, head = now.get("ask"), now.get("there"), now["head"]
    if now.get("remote") and not ask:
        return {"behind": None, "why": "The panel only compares with GitHub"}
    if not ask or not there or not head:
        return {"behind": None}
    helper = ["-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential"] if which("gh") else []
    said = git(P.home, *helper, "ls-remote", ask, there, timeout=25)
    if said is None:
        return {"behind": None, "why": "It could not be reached, or it needs a sign-in"}
    if not said:
        return {"behind": None, "why": f"The branch {now['branch']} is not there"}
    sha = said.split()[0]
    if sha == head:
        return {"behind": 0, "ahead": 0}
    def between(a: str, b: str) -> int | None:
        said = git(path, "rev-list", "--count", f"{a}..{b}")
        return int(said) if said and said.isdigit() else None          # no answer is not the same as nothing
    if git(path, "cat-file", "-e", f"{sha}^{{commit}}") is not None:
        there, here = between(head, sha), between(sha, head)
        return {"behind": None, "why": "Git could not compare them, for example because only a part of the history is here"} if there is None or here is None else {"behind": there, "ahead": here}
    here = (scan_tools.output(["gh", "api", f"repos/{ask[19:-4]}/compare/{head}...{sha}", "--jq", '"\\(.ahead_by) \\(.behind_by)"'], 25) or "").split()
    if len(here) == 2 and all(w.isdigit() for w in here):    # GitHub has this very commit, so it can count both ways
        return {"behind": int(here[0]), "ahead": int(here[1])}
    known = git(path, "rev-parse", "--verify", "-q", now.get("track") or "") or head
    said = scan_tools.output(["gh", "api", f"repos/{ask[19:-4]}/compare/{known}...{sha}", "--jq", '"\\(.status) \\(.ahead_by)"'], 25)
    words = (said or "").split()
    count = int(words[1]) if len(words) == 2 and words[1].isdigit() and (words[0] in ("ahead", "identical") or known == head) else None          # when the history there was written anew, the two counts don't add up
    if count is not None and known != head:
        more = between(head, known)
        count = None if more is None else count + more
    return {"behind": count if count is not None else -1, "ahead": between(known, head) or 0 if known != head else 0}


# ------------------------------------------------------------------ versions
def _numbers(version: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", re.split(r"[-+]", version.lstrip("v"))[0])] or [0]


def small(eco: str, have: str, new: str) -> bool:
    """Whether a newer version belongs to the same line, and so should work the same way. In a 0.x version the second number counts, except in Python and Go."""
    a, b = [*_numbers(have), 0], [*_numbers(new), 0]
    if a[0] >= 1900:                                     # a year
        return True
    return a[0] == b[0] and (a[0] > 0 or eco in ("PyPI", "Go") or a[1] == b[1])


def ready(version: str) -> bool:
    return bool(re.match(r"v?\d", version)) and version_key(version)[1] == 1


class Lists:
    """The public lists, asked once per package and remembered for half a day."""

    def __init__(self) -> None:
        self.versions: dict[str, list[Any]] = {}         # "eco name": [when, the finished versions]
        self.problems: dict[str, dict[str, Any]] = {}     # id: what the security list says
        self.open: dict[str, list[Any]] = {}              # GitHub repository: [when, whether anybody can see it]
        self.lock = threading.Lock()

    def fetch(self, url: str, data: Any = None, accept: str = "application/json") -> bytes:
        body = json.dumps(data).encode() if data is not None else None
        request = Request(url, body, {"User-Agent": "control-panel", "Accept": accept, "Accept-Encoding": "gzip", **({"Content-Type": "application/json"} if body else {})})
        for again in (True, False):
            try:
                with urlopen(request, timeout=25) as reply:
                    raw = reply.read()
                    return gzip.decompress(raw) if reply.headers.get("Content-Encoding") == "gzip" else raw
            except HTTPError as error:
                if not again or error.code not in (429, 500, 502, 503, 504):
                    raise
                time.sleep(2)
        raise OSError("no answer")

    def for_all(self, name: str) -> bool:
        """Whether anybody can get this Go or Swift package. Its name says where it is kept. Only GitHub itself is asked about what GitHub keeps, without a sign-in; any other place that is not well known could be somebody's own."""
        if _OPEN_CODE.match(name):
            return True
        if not (m := re.match(r"github\.com/[\w.-]+/[\w.-]+", name)):
            return False
        kept = self.open.get(m[0].lower())
        if not kept or time.time() - kept[0] > FRESH:
            kept = self.open[m[0].lower()] = [time.time(), self._is_there(f"https://{m[0]}")]
        return kept[1]

    def _is_there(self, url: str) -> bool:
        try:
            with urlopen(Request(url, method="HEAD", headers={"User-Agent": "control-panel"}), timeout=15) as reply:
                return urlsplit(reply.url).hostname == "github.com" and not urlsplit(reply.url).path.startswith("/login")
        except (OSError, ValueError):
            return False

    def newest(self, eco: str, name: str) -> list[str]:
        """Every finished version of a package."""
        key = f"{eco} {name}"
        kept = self.versions.get(key)
        if kept and time.time() - kept[0] < FRESH:
            return kept[1]
        found = [v for v in self._ask(eco, name) if ready(v)]
        with self.lock:
            self.versions[key] = [time.time(), sorted(found, key=version_key)[-400:]]
        return self.versions[key][1]

    def _ask(self, eco: str, name: str) -> list[str]:
        if eco == "npm":
            data = json.loads(self.fetch(f"https://registry.npmjs.org/{quote(name, safe='@')}", accept="application/vnd.npm.install-v1+json"))
            top = (data.get("dist-tags") or {}).get("latest")
            return [v for v, e in (data.get("versions") or {}).items() if not e.get("deprecated") and (not top or version_key(v) <= version_key(top))]
        if eco == "PyPI":
            data = json.loads(self.fetch(f"https://pypi.org/pypi/{quote(name)}/json"))
            return [v for v, files in (data.get("releases") or {}).items() if files and not all(f.get("yanked") for f in files)]
        if eco == "crates.io":
            low = name.lower()
            folder = {1: "1", 2: "2", 3: f"3/{low[0]}"}.get(len(low)) or f"{low[:2]}/{low[2:4]}"
            return [e["vers"] for line in self.fetch(f"https://index.crates.io/{folder}/{quote(low)}").decode().splitlines() if line and not (e := json.loads(line)).get("yanked")]
        if eco == "Go":
            path = re.sub(r"[A-Z]", lambda m: "!" + m[0].lower(), name)
            return [v.lstrip("v") for v in self.fetch(f"https://proxy.golang.org/{quote(path, safe='/!')}/@v/list").decode().split() if "+incompatible" not in v]
        if eco == "RubyGems":
            return [v["number"] for v in json.loads(self.fetch(f"https://rubygems.org/api/v1/versions/{quote(name)}.json")) if not v.get("prerelease")]
        if eco == "Packagist":
            return [v["version"].lstrip("v") for v in json.loads(self.fetch(f"https://repo.packagist.org/p2/{quote(name)}.json"))["packages"][name]]
        if eco == "Pub":
            return [v["version"] for v in json.loads(self.fetch(f"https://pub.dev/api/packages/{quote(name)}"))["versions"] if not v.get("retracted")]
        if eco == "NuGet":
            return json.loads(self.fetch(f"https://api.nuget.org/v3-flatcontainer/{quote(name.lower())}/index.json"))["versions"]
        return []

    def known_problems(self, wanted: list[tuple[str, str, str]], log: Callable[[str], None]) -> dict[tuple[str, str, str], list[dict[str, Any]]]:
        """{(eco, name, version): what is known against it}"""
        ids: dict[tuple[str, str, str], list[str]] = {}
        stamps: dict[str, str] = {}

        def batch(rows: list[tuple[str, str, str]]) -> None:
            queries = [{"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in rows]
            while queries:
                again, keep = [], []
                for row, query, answer in zip(rows, queries, json.loads(self.fetch("https://api.osv.dev/v1/querybatch", {"queries": queries})).get("results", [])):
                    for hit in answer.get("vulns") or []:
                        ids.setdefault(row, []).append(hit["id"])
                        stamps[hit["id"]] = hit.get("modified", "")
                    if answer.get("next_page_token"):
                        again.append({**query, "page_token": answer["next_page_token"]})
                        keep.append(row)
                queries, rows = again, keep
        rows = sorted(set(wanted))
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(batch, [rows[i:i + 500] for i in range(0, len(rows), 500)]))
        fresh = [i for i, stamp in stamps.items() if (self.problems.get(i) or {}).get("modified") != stamp]
        if fresh:
            log(f"Reading about {len(fresh)} known problems")

        def read(problem: str) -> None:
            data = json.loads(self.fetch(f"https://api.osv.dev/v1/vulns/{quote(problem)}"))
            self.problems[problem] = {"id": problem, "modified": stamps[problem], "aliases": data.get("aliases") or [], "summary": (data.get("summary") or (data.get("details") or "").strip().split("\n")[0])[:200], "gone": bool(data.get("withdrawn")),
                                      "level": "MALWARE" if problem.startswith("MAL-") else str((data.get("database_specific") or {}).get("severity") or "").upper(),
                                      "affected": [{"name": a["package"]["name"], "eco": a["package"]["ecosystem"], "ranges": [r["events"] for r in a.get("ranges") or [] if r.get("type") != "GIT"]} for a in data.get("affected") or [] if a.get("package")]}
        with ThreadPoolExecutor(16) as pool:
            list(pool.map(read, fresh))
        return {row: [self.problems[i] for i in found if i in self.problems and not self.problems[i]["gone"]] for row, found in ids.items()}


def fixed_in(problem: dict[str, Any], eco: str, name: str, have: str) -> str | None:
    """The first version after `have` without this problem."""
    out = []
    for part in problem["affected"]:
        if part["eco"].split(":")[0] == eco and lockfiles.plain(part["name"], eco) == lockfiles.plain(name, eco):
            for events in part["ranges"]:
                out += [e["fixed"] for e in events if e.get("fixed") and version_key(e["fixed"]) > version_key(have)]
    return min(out, key=version_key) if out else None


def risk(eco: str, name: str, have: str, problems: list[dict[str, Any]], *, direct: bool, dev: bool) -> dict[str, Any]:
    """One line for one package, however many problems are known against it. The same problem can be on the list under several names."""
    groups: list[dict[str, Any]] = []
    for p in problems:
        names = {p["id"], *p["aliases"]}
        same = next((g for g in groups if g["names"] & names), None)
        if same:
            same["names"] |= names
            same["all"].append(p)
        else:
            groups.append({"names": names, "all": [p]})
    rows = []
    for g in groups:
        best = max(g["all"], key=lambda p: (WORST.get(p["level"], 0), bool(p["summary"])))
        fixes = [f for p in g["all"] if (f := fixed_in(p, eco, name, have))]
        rows.append({"id": next((n for n in sorted(g["names"]) if n.startswith("CVE-")), best["id"]), "see": best["id"], "level": WORST.get(best["level"], 0), "summary": best["summary"], "fixed": min(fixes, key=version_key) if fixes else None})
    rows.sort(key=lambda r: -r["level"])
    fixes = [r["fixed"] for r in rows if r["fixed"]]
    fixed = max(fixes, key=version_key) if fixes else None
    return {"name": name, "have": have, "level": LEVEL[rows[0]["level"]], "count": len(rows), "summary": rows[0]["summary"], "problems": rows[:12], "fixed": fixed, "all": len(fixes) == len(rows), "small": bool(fixed and small(eco, have, fixed)), "direct": direct, "dev": dev}


# ------------------------------------------------------------------ one project
def known(tests: set[tuple[str, str]], part: dict[str, Any], root: Path) -> str | None:
    """How this part's own tests are run, in a word, or None when it has none."""
    folder, eco = part["dir"], part["eco"]
    under = lambda kind: any(k == kind and (folder == "." or d == folder or d.startswith(folder + "/")) for d, k in tests)  # noqa: E731
    if eco == "npm":
        try:
            script = str((json.loads(read_text(root / folder / "package.json", 2_000_000) or "{}").get("scripts") or {}).get("test") or "")
        except (ValueError, AttributeError):
            script = ""
        return "test" if script and "no test specified" not in script else None
    if eco == "PyPI":
        return "pytest" if under("py") else None
    if eco == "Go":
        return "go test" if under("go") else None
    if eco == "crates.io":
        found = git(root / folder, "grep", "-l", "-F", "-e", "#[test]", "-e", "#[tokio::test]", "--", "*.rs", timeout=20)
        return "cargo test" if found else None
    return None


class Care:
    """Checks the projects in the background and remembers what it found."""

    def __init__(self) -> None:
        self.lists, self.lock, self.doing, self.saving = Lists(), threading.Lock(), "", threading.RLock()
        try:
            self.data = json.loads(self._file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.data = {"when": None, "older": False, "projects": [], "kept": {}, "missed": []}

    @property
    def _file(self) -> Path:
        return P.state / "projects.json"

    def public(self) -> dict[str, Any]:
        left = [n for n in older_places() if (P.home / n).is_dir()]
        return {**self.data, "checking": self.lock.locked(), "doing": self.doing, "looked": [P.tilde(p) for p in places(False)], "olderPlaces": [f"~/{n}" for n in left]}

    def find(self, project: str) -> dict[str, Any] | None:
        return next((p for p in self.data["projects"] if p["id"] == project), None)

    def save(self) -> None:
        private_dir(P.state)
        with self.saving:
            write_private(self._file, json.dumps(self.data, ensure_ascii=False))

    def check(self, older: bool | None = None) -> None:
        """Everything again. `older` also looks in the folders that are left out otherwise, and is remembered."""
        if not self.lock.acquire(blocking=False):
            return
        try:
            older = self.data["older"] if older is None else older
            self.doing = "Looking for projects"
            found = find()
            if older:
                self.doing = "Looking in the older folders. This takes a few minutes"
                found += [{**p, "older": True} for p in find(True)]
            self._check(found, {"older": older, "when": time.time()})
        finally:
            self.doing = ""
            self.lock.release()

    def check_one(self, project: str) -> None:
        """One project again, after something changed in it."""
        old = self.find(project)
        if not old or not self.lock.acquire(blocking=False):
            return
        try:
            self.doing = f"Checking {old['name']}"
            found = [p for p in _walk(Path(old["path"]), old["older"]) if p["path"] == old["path"]]
            self._check([{**p, "older": old["older"]} for p in found], {}, [p for p in self.data["projects"] if p["id"] != project])
        finally:
            self.doing = ""
            self.lock.release()

    def _check(self, found: list[dict[str, Any]], more: dict[str, Any], others: list[dict[str, Any]] = []) -> None:  # noqa: B006
        missed: list[str] = []
        away = sorted(P.tilde(p["path"]) for p in found if p["cloud"])
        found = [p for p in found if not p["cloud"]]
        if more:
            more = {**more, "cloud": away}
        me = git(P.home, "config", "--get", "user.email")

        def look(p: dict[str, Any]) -> dict[str, Any]:
            root = Path(p["path"])
            parts, unread = lockfiles.parts(root, p["files"], P.home)
            now = state(p["path"], me) if p["git"] else {}
            return {**p, "id": hashlib.sha1(p["path"].encode()).hexdigest()[:16], "parts": parts, "unread": unread, "now": now, "online": behind(p["path"], now) if p["git"] else {}}
        self.doing = f"Looking at {len(found)} projects" if len(found) > 1 else self.doing
        with ThreadPoolExecutor(8) as pool:
            rows = list(pool.map(look, found))
        own = _own_code([*rows, *({"parts": [], "now": {k: o.get(k) for k in ("remote", "mine")}} for o in others)])
        code = {name for r in rows for part in r["parts"] if part["eco"] in ("Go", "SwiftURL") for name, _, _ in part["packages"] if not own(name)}
        self.doing = f"Asking GitHub which of {len(code)} packages are public" if code else self.doing
        with ThreadPoolExecutor(8) as pool:
            public = {name for name, yes in zip(code, pool.map(self.lists.for_all, code)) if yes}
        mine = lambda eco, name: eco in ("Go", "SwiftURL") and name not in public  # noqa: E731
        every = [(part["eco"], name, version) for r in rows for part in r["parts"] for name, version, _ in part["packages"] if not mine(part["eco"], name)]
        self.doing = f"Comparing {len(set(every)):,} packages with the list of known security problems"
        problems: dict[tuple[str, str, str], list[dict[str, Any]]] | None = {}
        try:
            problems = self.lists.known_problems(every, lambda text: setattr(self, "doing", text)) if every else {}
        except (OSError, ValueError, KeyError) as error:
            problems = None
            missed.append(f"The list of known security problems did not answer ({type(error).__name__}), so new problems may be missing")
        asked = sorted({(part["eco"], name) for r in rows for part in r["parts"] for name in part["direct"] if not mine(part["eco"], name)})
        self.doing = f"Looking up the newest version of {len(asked):,} packages"
        unknown: set[tuple[str, str]] = set()

        def newest(key: tuple[str, str]) -> None:
            try:
                self.lists.newest(*key)
            except (OSError, ValueError, KeyError):
                unknown.add(key)
        with ThreadPoolExecutor(12) as pool:
            list(pool.map(newest, asked))
        if len(unknown) > len(asked) / 2 and len(asked) > 3:
            missed.append("Most package lists did not answer. Check your internet connection and check again")
        done = [self._finish(r, problems, unknown, mine) for r in rows] + others
        by_remote: dict[str, list[dict[str, Any]]] = {}
        for p in done:
            if p["remote"]:
                by_remote.setdefault(p["remote"].lower(), []).append(p)
        for p in done:
            p["copies"] = [P.tilde(o["path"]) for o in by_remote.get((p["remote"] or "").lower(), []) if o is not p]
        gone = [(k, v) for k, v in list(self.data["kept"].items()) if _gone(v)]          # also of a project that was not looked at this time
        with self.saving:
            for k, v in gone:
                if self.data["kept"].get(k) == v:            # an update can have made a new one while this was looking
                    del self.data["kept"][k]
            self.data = {**self.data, **more, "projects": sorted(done, key=lambda p: p["path"].lower()), "missed": missed if more or missed else self.data["missed"]}
        self.save()

    def _finish(self, r: dict[str, Any], problems: dict[tuple[str, str, str], list[dict[str, Any]]] | None, unknown: set[tuple[str, str]], mine: Callable[[str, str], bool]) -> dict[str, Any]:
        """`problems` is None when the list could not be asked. Then what was known before stays, for packages that did not change since."""
        root, parts = Path(r["path"]), []
        before = {q["id"]: q for q in (self.find(r["id"]) or {"parts": []})["parts"]}
        earlier = {k: q["risks"] for k, q in before.items()}
        for part in r["parts"]:
            eco, direct = part["eco"], set(part["direct"])
            id_ = hashlib.sha1(f"{part['dir']}/{part['file']}".encode()).hexdigest()[:10]
            risks = [risk(eco, n, v, hits, direct=n in direct, dev=dev) for n, v, dev in part["packages"] if (hits := (problems or {}).get((eco, n, v)))]
            risks += [x for x in earlier.get(id_, []) if (problems is None or mine(eco, x["name"])) and (x["name"], x["have"]) in {(n, v) for n, v, _ in part["packages"]}]          # also when GitHub did not say whether it is public
            outdated = []
            for name in part["direct"]:
                found = {v for n, v, _ in part["packages"] if n == name}
                have = own_one if (own_one := (part.get("top") or {}).get(name)) in found else max(found, key=version_key)          # the project's own one, when other packages bring more versions along
                kept = self.lists.versions.get(f"{eco} {name}")
                if not kept and (eco, name) in unknown:         # the list did not answer, so what was known before stays
                    outdated += [o for o in (before.get(id_) or {}).get("outdated", []) if o["name"] == name and o["have"] == have]
                above = [v for v in kept[1] if version_key(v) > version_key(have)] if kept else []
                if above:
                    line = [v for v in above if small(eco, have, v)]
                    outdated.append({"name": name, "have": have, "latest": above[-1], "small": line[-1] if line else None})
            parts.append({"id": id_, "private": part.get("private"), **{k: part[k] for k in ("dir", "file", "kind", "eco", "label", "made", "members")}, "count": len(part["packages"]), "folders": part.get("folders"),
                          "risks": sorted(risks, key=lambda x: (-WORST.get(x["level"].upper(), 0), x["name"])), "outdated": outdated, "unasked": sum((eco, n) in unknown for n in direct), "hidden": len({n for n, _, _ in part["packages"] if mine(eco, n)}), "tests": known(r["tests"], part, root) if part["file"] else None})
        now = r["now"]
        return {"id": r["id"], "path": r["path"], "name": root.name, "git": r["git"], "older": bool(r.get("older")), "remote": now.get("remote"), "branch": now.get("branch"), "changed": now.get("changed"), "head": now.get("head"), "mine": now.get("mine"),
                "closed": bool(now.get("closed")), "behind": r["online"].get("behind"), "ahead": r["online"].get("ahead"), "why": r["online"].get("why"), "parts": parts, "unread": r["unread"], "checked": time.time(), "stale": problems is None and any(p["count"] for p in parts),
                "lock": guard.lock_reason(r["path"], now.get("remote"))}


def _gone(kept: dict[str, Any]) -> bool:
    """Whether an update has no branch any more. One that was written down just now can still be waiting for its branch."""
    return time.time() - (kept.get("when") or 0) > 300 and _branch_is_there(kept) is False


def _branch_is_there(kept: dict[str, Any]) -> bool | None:
    """None when git did not say, for example because it took too long."""
    if not os.path.isdir(kept["path"]):
        return False
    if kept.get("state") == "used":
        return True
    said = git(kept["path"], "for-each-ref", "--format=%(objectname)", f"refs/heads/{kept['branch']}")
    return None if said is None else said == kept["commit"]


def _own_code(rows: list[dict[str, Any]]) -> Callable[[str], bool]:
    """Go and Swift packages can be private code. Those of the owners of these repositories, and what Go itself is told to keep private, are not looked up."""
    if not any(part["eco"] in ("Go", "SwiftURL") for r in rows for part in r["parts"]):
        return lambda name: False
    own = tuple("/".join(r["now"]["remote"].split("/")[:2]) + "/" for r in rows if r["now"].get("remote") and r["now"].get("mine"))
    said = scan_tools.output(["go", "env", "GOPRIVATE"], 15) if which("go") else ",".join(re.findall(r"(?m)^GOPRIVATE=(.*)$", read_text(P.expand(f"{system.SUPPORT}/go/env"), 100_000) or ""))
    if said is None:                                             # nobody can say which ones are private, so none of them
        return lambda name: True
    kept = [p.strip().rstrip("/") for p in said.split(",") if p.strip()]          # such as *.example.com or github.com/me/*, for the first parts of a name
    return lambda name: name.startswith(own) or any(fnmatchcase("/".join(name.split("/")[:p.count("/") + 1]), p) for p in kept)
