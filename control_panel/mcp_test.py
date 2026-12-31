"""Start or call one MCP server the way an app would, ask what it offers, and say in plain words how it went.

Speaks both generations of the protocol: servers from 2026-07-28 on answer `server/discover`; older ones need `initialize`.
"""

from __future__ import annotations

from functools import partial
import json
import os
import queue
import re
import signal
import subprocess
import threading
import time
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import keys, scan_tools, system
from .apps import canonical, which
from .paths import P
from .redact import VAULT
from .safety import on_this_computer

MODERN, LEGACY = "2026-07-28", "2025-11-25"
CLIENT = {"name": "mac-control-panel", "version": "1"}
META = {"io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientInfo": CLIENT, "io.modelcontextprotocol/clientCapabilities": {}}
MODERN_ERRORS = {-32022, -32021, -32020}
START_LIMIT, REPLY_LIMIT, PROBE_LIMIT, PAGES = 75, 30, 6, 20


class Failed(Exception):
    def __init__(self, note: str, state: str = "failed") -> None:
        super().__init__(note)
        self.state = state


def expand(value: str, folder: str | None, plugin: str | None, *, outside: bool = True) -> str:
    """Fill in ${NAME}, {env:NAME} and the folder variables apps use. An unset variable is an error, not an empty string.
    `outside` is whether variables of this computer may be filled in, which can be keys.
    `folder` is the project, and None for a server that is set up for the whole computer: which project it gets is up to the app."""
    known = {"workspaceFolder": folder, "CLAUDE_PROJECT_DIR": folder, "userHome": str(P.home), "HOME": str(P.home)}
    if plugin:
        known |= {"CLAUDE_PLUGIN_ROOT": plugin, "PLUGIN_ROOT": plugin, "extensionPath": plugin}

    def fill(match: re.Match[str]) -> str:
        name, _, default = (match.group(1) or match.group(2)).removeprefix("env:").partition(":-")
        if name in known and known[name] is None:
            raise Failed("It works on the project that is open in your app, so it can’t be tested from here", "unknown")
        if name not in known and name in os.environ and not outside:
            raise Failed(f"It belongs to a project and asks for {name}, a variable of this {system.COMPUTER}. Press Test on it if that may be sent to its address", "unknown")
        found = known.get(name, os.environ.get(name, default or None))
        if found is None:
            raise Failed(f"It needs a variable called {name}, which is not set")
        return found

    return re.sub(r"\$\{([\w:.-]+)\}|\{(env:\w+)\}", fill, value)


def run(entry: dict[str, Any], *, project: str | None = None, plugin: str | None = None, beside: str | None = None, outside: bool = True) -> dict[str, Any]:
    """`beside` is the folder of the settings file, where apps look for a command written as a relative path."""
    server, started = canonical(entry), time.time()
    folder = project or str(P.home)
    if not project and beside and server["transport"] == "stdio" and str(server["command"]).startswith("."):
        folder = beside
    out, about = {"at": started}, folder if project else None  # type: ignore[var-annotated]
    filled: dict[str, Any] | None = None
    try:
        if project and not os.path.isdir(project):           # started somewhere else it could be another program
            raise Failed(f"The folder of its project, {P.tilde(project)}, is not there any more")
        fill = partial(expand, folder=about, plugin=plugin, outside=outside)
        filled = {**server, "command": server["command"] and fill(str(server["command"])), "args": [fill(a) for a in server["args"]], "cwd": server.get("cwd") and fill(str(server["cwd"])),
                  "env": {k: fill(str(v)) for k, v in server["env"].items()}, "url": server["url"] and fill(str(server["url"])),
                  "headers": {k: fill(str(v)) for k, v in server["headers"].items()}}
        VAULT.learn_entry(filled)
        info, tools = _stdio(filled, plugin or folder) if server["transport"] == "stdio" else _http(filled)
        name = " ".join(str(x) for x in (info.get("title") or info.get("name"), info.get("version")) if x)
        more = isinstance(tools, Part)
        out |= {"state": "ok", "server": keys.without_any([name], filled)[0][:80], "tools": keys.without_any([str(t.get("name"))[:80] for t in tools if isinstance(t, dict)][:300], filled), "count": len(tools), **({"more": True} if more else {}),
                "tokens": len(json.dumps(tools, ensure_ascii=False)) // 4, "note": f"It offers {'more than ' if more else ''}{len(tools)} tool{'s' if len(tools) != 1 else ''}."}
    except Failed as error:
        out |= {"state": error.state, "note": keys.without(str(error), entry if filled is None else filled)[:500]}
    except Exception as error:  # noqa: BLE001 - whatever went wrong is the answer
        out |= {"state": "failed", "note": f"It could not be checked ({type(error).__name__})."}
    out["ms"] = round((time.time() - started) * 1000)
    return out


class Part(list[Any]):
    """A tool list that goes on: it had more pages than anybody would wait for."""


def _tools(result: Any, more: Callable[[int, str], Any], *, modern: bool = False) -> list[Any]:
    """All tools of a server. A long list comes in pages, and `more` asks for the next one by a request number and what the last page said."""
    out: list[Any] = []
    if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
        raise Failed("It connected, but what it sent is not a list of tools")
    for page in range(PAGES):
        if modern and isinstance(result, dict) and "resultType" not in result:
            raise Failed("It answered, but its tool list leaves out a field the current protocol requires (resultType), so some apps will refuse it")
        found = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(found, list):
            raise Failed(f"It listed {len(out)} tools and then did not send the rest of the list, so apps can miss some of them")
        out += found
        cursor = result.get("nextCursor") if isinstance(result, dict) else None
        if not isinstance(cursor, str) or not cursor:
            return out
        if page + 1 < PAGES:
            result = more(10 + page, cursor)
    return Part(out)


def _hello(reply: dict[str, Any]) -> bool:
    """Whether this is how an MCP server introduces itself. Another program can answer anything."""
    result = reply.get("result")
    return isinstance(result, dict) and bool(result.get("protocolVersion") or result.get("serverInfo"))


def _message(reply: dict[str, Any]) -> str:
    error = reply.get("error") or {}
    return str(error.get("message") or "no reason given") if isinstance(error, dict) else str(error)


# ---------------------------------------------------------------- servers that run on this Mac
def _stdio(server: dict[str, Any], folder: str) -> tuple[dict[str, Any], list[Any]]:
    cwd = os.path.join(folder, os.path.expanduser(str(server.get("cwd") or "")))          # not made shorter: behind a link, .. leads somewhere else
    if not os.path.isdir(cwd):          # starting it somewhere else could run another file with the same name
        raise Failed(f"It should start in {P.tilde(os.path.normpath(cwd))}, but that folder is not there any more")
    program = os.path.join(cwd, server["command"]) if server["command"].startswith(".") else which(server["command"])
    if not program or not os.path.exists(program):
        raise Failed(f"The command “{os.path.basename(server['command'])}” is not {'in ' + P.tilde(os.path.normpath(cwd)) if server['command'].startswith('.') else 'on this ' + system.COMPUTER}")
    try:
        process = subprocess.Popen([program, *server["args"]], cwd=cwd, env={**scan_tools.env(), **server["env"]}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, errors="replace", start_new_session=True)
    except OSError as error:
        raise Failed(f"It could not be started: {error.strerror}") from error
    replies: queue.Queue[dict[str, Any] | None] = queue.Queue()
    errors: list[str] = []

    def read() -> None:
        assert process.stdout
        for line in process.stdout:
            try:
                data = json.loads(line)
            except ValueError:
                continue                        # some servers print a banner first
            if isinstance(data, dict):
                replies.put(data)
        replies.put(None)

    def drain() -> None:
        assert process.stderr
        for line in process.stderr:
            errors.append(line.strip())
            del errors[:-40]

    readers = [threading.Thread(target=read, daemon=True), threading.Thread(target=drain, daemon=True)]
    for reader in readers:
        reader.start()

    def send(data: dict[str, Any]) -> None:
        try:
            assert process.stdin
            process.stdin.write(json.dumps({"jsonrpc": "2.0", **data}) + "\n")
            process.stdin.flush()
        except (BrokenPipeError, OSError):
            pass                                # the missing reply explains it

    def wait(number: int, limit: float) -> dict[str, Any] | None:
        end = time.time() + limit
        while time.time() < end:
            try:
                data = replies.get(timeout=max(0.05, end - time.time()))
            except queue.Empty:
                return None
            if data is None:
                process.wait(timeout=5)
                time.sleep(0.1)
                said = _telling(errors)
                raise Failed("It stopped right after starting" + (f": {said}" if said else ""))
            if data.get("id") == number and "method" not in data:
                return data
        return None

    try:
        send({"id": 1, "method": "server/discover", "params": {"_meta": META}})
        reply = wait(1, PROBE_LIMIT)
        if reply and "result" in reply and (reply["result"] or {}).get("supportedVersions"):
            send({"id": 2, "method": "tools/list", "params": {"_meta": META}})
            answer, new = wait(2, REPLY_LIMIT), True
            info = reply["result"].get("serverInfo") or (reply["result"].get("_meta") or {}).get("io.modelcontextprotocol/serverInfo") or {}
        else:
            send({"id": 3, "method": "initialize", "params": {"protocolVersion": LEGACY, "capabilities": {}, "clientInfo": CLIENT}})
            hello = wait(3, START_LIMIT)
            if hello is None:
                raise Failed(f"It started but did not answer within {START_LIMIT} seconds")
            if "error" in hello:
                raise Failed(f"It refused the connection: {_message(hello)}")
            if not _hello(hello):
                raise Failed("It answered, but not like an MCP server")
            send({"method": "notifications/initialized"})
            info = hello["result"].get("serverInfo") or {}
            if "tools" not in (hello["result"].get("capabilities") or {}):
                return info, []
            send({"id": 4, "method": "tools/list", "params": {}})
            answer, new = wait(4, REPLY_LIMIT), False
        if answer is None:
            raise Failed("It connected but did not list its tools")
        if "error" in answer:
            raise Failed(f"It connected but could not list its tools: {_message(answer)}")

        def more(number: int, cursor: str) -> Any:
            send({"id": number, "method": "tools/list", "params": {"cursor": cursor, **({"_meta": META} if new else {})}})
            return (wait(number, REPLY_LIMIT) or {}).get("result")
        return info, _tools(answer.get("result"), more, modern=new)
    finally:
        _stop(process, readers)


def _telling(errors: list[str]) -> str:
    """The one line that says most about what went wrong. npm for one ends with lines that only point to a log."""
    lines = [e for e in errors if e and not re.search(r"complete log of this run|npm (error|ERR!) (code|errno|syscall|path)\b|In most cases you or one|Node\.js v\d|^at ", e)]
    for pattern in (r"No matching version|404 Not Found|Cannot find (module|package)|ModuleNotFoundError|No module named|EACCES|Permission denied|Unsupported engine|is required|must be set|not set", r"error|not found|missing|required|invalid|denied|cannot|failed"):
        if found := [e for e in lines if re.search(pattern, e, re.I)]:
            return found[-1]
    return lines[-1] if lines else ""


def _stop(process: subprocess.Popen[str], readers: list[threading.Thread]) -> None:
    """End the test copy and anything it started."""
    try:
        assert process.stdin
        process.stdin.close()
        process.wait(timeout=2)
    except (OSError, subprocess.TimeoutExpired):
        pass
    for sign in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(process.pid, sign)
        except (ProcessLookupError, PermissionError):
            break
        time.sleep(0.4)
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        pass
    for reader in readers:
        reader.join(timeout=1)
    for pipe in (process.stdout, process.stderr):
        if pipe and not any(r.is_alive() for r in readers):
            pipe.close()


# ---------------------------------------------------------------- servers on the web
class _SameHost(HTTPRedirectHandler):
    """Headers can hold a key, so a redirect to another host is not followed."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if Request(newurl).host != req.host or not newurl.startswith(req.type + ":"):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http(server: dict[str, Any]) -> tuple[dict[str, Any], list[Any]]:
    url, session = server["url"], {}
    opener = build_opener(_SameHost)

    def post(data: dict[str, Any], extra: dict[str, str]) -> tuple[int, dict[str, Any] | None]:
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "User-Agent": CLIENT["name"], **server["headers"], **session, **extra}
        request = Request(url, json.dumps({"jsonrpc": "2.0", **data}).encode(), headers, method="POST")
        try:
            with opener.open(request, timeout=REPLY_LIMIT) as reply:
                if reply.headers.get("Mcp-Session-Id"):
                    session["Mcp-Session-Id"] = reply.headers["Mcp-Session-Id"]
                return reply.status, _body(reply, data.get("id"))
        except HTTPError as error:
            raw = error.read(200_000)
            error.close()
            if error.code in (401, 403):
                raise Failed("It is reachable and asks for a sign-in. Your app may already be signed in; the panel can’t see that." if error.code == 401 and not server["headers"]
                             else "It refused the key or sign-in in this settings file." if error.code == 401 else "It is reachable but refused access.", "sign-in") from error
            try:
                body = json.loads(raw)
            except ValueError:
                body = None
            return error.code, body if isinstance(body, dict) else None
        except (URLError, TimeoutError, OSError) as error:
            reason = getattr(error, "reason", error)
            local = on_this_computer(url)
            raise Failed(f"Nothing is running at that address on this {system.COMPUTER}" if local else f"It could not be reached: {reason}") from error

    def modern(number: int, method: str, **params: Any) -> tuple[int, dict[str, Any] | None]:
        return post({"id": number, "method": method, "params": {**params, "_meta": META}}, {"MCP-Protocol-Version": MODERN, "Mcp-Method": method})

    if server["transport"] == "sse":
        return _sse(opener, server)
    status, reply = modern(1, "server/discover")
    if status == 200 and reply and ((reply.get("result") or {}).get("supportedVersions") or (reply.get("error") or {}).get("code") in MODERN_ERRORS):
        result = reply.get("result") or {}
        info = result.get("serverInfo") or (result.get("_meta") or {}).get("io.modelcontextprotocol/serverInfo") or {}
        (status, reply), new = modern(2, "tools/list"), True
    else:
        status, hello = post({"id": 3, "method": "initialize", "params": {"protocolVersion": LEGACY, "capabilities": {}, "clientInfo": CLIENT}}, {})
        if status in (400, 404, 405) and not (hello or {}).get("error"):          # the older kind of server only takes a GET here
            try:
                return _sse(opener, server)
            except Failed as error:
                if error.state != "failed":
                    raise
        if status != 200 or not hello or not _hello(hello):
            raise Failed(f"It answered, but not like an MCP server (code {status})" + (f": {_message(hello)}" if hello and hello.get("error") else ""))
        version = {"MCP-Protocol-Version": str(hello["result"].get("protocolVersion") or LEGACY)}
        info = hello["result"].get("serverInfo") or {}
        post({"method": "notifications/initialized"}, version)
        if "tools" not in (hello["result"].get("capabilities") or {}):
            return info, []                                  # it only has other things, such as files to read
        (status, reply), new = post({"id": 4, "method": "tools/list", "params": {}}, version), False
    if status != 200 or not reply or "result" not in reply:
        raise Failed("It connected but did not list its tools" + (f": {_message(reply)}" if reply and reply.get("error") else ""))

    def more(number: int, cursor: str) -> Any:
        answer = modern(number, "tools/list", cursor=cursor) if new else post({"id": number, "method": "tools/list", "params": {"cursor": cursor}}, version)
        return (answer[1] or {}).get("result")
    return info, _tools(reply["result"], more, modern=new)


def _body(reply: Any, number: Any) -> dict[str, Any] | None:
    if "text/event-stream" not in (reply.headers.get("Content-Type") or ""):
        raw = reply.read(20_000_000)
        try:
            data = json.loads(raw) if raw.strip() else None
        except ValueError:
            return None
        return data if isinstance(data, dict) and (number is None or data.get("id") in (number, None)) else None          # an answer to something else is no answer
    if number is None:
        return None
    data, end = "", time.time() + REPLY_LIMIT
    for raw in reply:
        line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        if line.startswith("data:"):
            data += line[5:].strip()
        elif not line and data:
            try:
                message = json.loads(data)
            except ValueError:
                message = None
            data = ""
            if isinstance(message, dict) and message.get("id") == number:
                return message
        if time.time() > end:
            break
    return None


def _sse(opener: Any, server: dict[str, Any]) -> tuple[dict[str, Any], list[Any]]:
    try:
        with opener.open(Request(server["url"], headers={"Accept": "text/event-stream", "User-Agent": CLIENT["name"], **server["headers"]}), timeout=15) as reply:
            if "text/event-stream" in (reply.headers.get("Content-Type") or ""):
                end = time.time() + 15
                for _ in range(50):                          # it starts by saying where to send questions. Any other feed does not
                    line = reply.readline(5000).decode("utf-8", errors="replace").strip()
                    if re.fullmatch(r"event:\s*endpoint", line):
                        raise Failed("It is reachable. It uses an older connection type, so its tools are not listed here.", "ok")
                    if time.time() > end or line.startswith("data:"):
                        break
            raise Failed("It answered, but not like an MCP server")
    except HTTPError as error:
        raise Failed("It is reachable and asks for a sign-in." if error.code in (401, 403) else f"It answered with an error (code {error.code})", "sign-in" if error.code in (401, 403) else "failed") from error
    except (URLError, TimeoutError, OSError) as error:
        raise Failed(f"It could not be reached: {getattr(error, 'reason', error)}") from error
