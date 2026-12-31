"""The AI apps and editors this panel knows: where each one looks for skills, MCP servers, agents and plugins.

Folder rules come from each app's own documentation (checked December 2026). `reads` lists folders an app also loads
for compatibility, so the panel can say "Grok will still load this from ~/.claude/skills".
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
import os
from pathlib import Path
import re
import shutil
from typing import Any

from . import desktop_files, system
from .paths import P
from .redact import VAULT, hide, rows, safe_args, safe_url, table

SUPPORT = system.SUPPORT


@dataclass(frozen=True)
class McpFile:
    path: str                 # relative to the home folder, or to a project folder
    key: str                  # table that holds the servers

    @property
    def fmt(self) -> str:
        return "toml" if self.path.endswith(".toml") else "json"


@dataclass(frozen=True)
class App:
    id: str
    name: str
    probes: tuple[str, ...]                       # any of these existing means the app is installed
    reload: str = ""
    skills: tuple[str, ...] = ()                  # own user folders; the first is where the panel deploys
    skills_reads: tuple[str, ...] = ()            # other apps' folders it also loads
    project_skills: tuple[str, ...] = ()
    project_skills_reads: tuple[str, ...] = ()
    mcp: McpFile | None = None
    project_mcp: McpFile | None = None
    mcp_reads: tuple[str, ...] = ()               # "user" or "project" files of other apps it also loads
    project_mcp_reads: tuple[str, ...] = ()
    mcp_style: str = "standard"
    transports: tuple[str, ...] = ("stdio", "http", "sse")
    toggle: str | None = None                     # "enabled" or "disabled" flag inside an MCP entry
    agents: tuple[str, ...] = ()
    commands: tuple[str, ...] = ()
    rules: tuple[str, ...] = ()
    hooks: tuple[str, ...] = ()
    builtin_skills: tuple[str, ...] = ()          # glob patterns
    extensions: str | None = None                 # folder holding extensions.json
    extension_cli: tuple[str, ...] = ()
    plugin_cli: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


APPS: tuple[App, ...] = (
    App("claude-code", "Claude Code", ("~/.local/bin/claude", "/opt/homebrew/bin/claude"),
        "Start a new Claude Code session",
        skills=(".claude/skills",), project_skills=(".claude/skills",),
        mcp=McpFile(".claude.json", "mcpServers"), project_mcp=McpFile(".mcp.json", "mcpServers"), mcp_style="claude",
        agents=(".claude/agents",), commands=(".claude/commands",), rules=(".claude/rules",),
        hooks=(".claude/settings.json", ".claude/settings.local.json"), plugin_cli="claude"),
    App("claude-desktop", "Claude Desktop", ("/Applications/Claude.app",), "Quit and reopen Claude",
        mcp=McpFile(f"{SUPPORT}/Claude/claude_desktop_config.json", "mcpServers"), transports=("stdio",)),
    App("codex", "Codex / ChatGPT", ("/Applications/ChatGPT.app", "~/.local/bin/codex"), "Restart ChatGPT or Codex",
        skills=(".agents/skills", ".codex/skills"), project_skills=(".agents/skills", ".codex/skills"),
        mcp=McpFile(".codex/config.toml", "mcp_servers"), project_mcp=McpFile(".codex/config.toml", "mcp_servers"),
        mcp_style="codex", transports=("stdio", "http"), toggle="enabled",
        agents=(".codex/agents",), commands=(".codex/prompts",), hooks=(".codex/hooks.json",),
        builtin_skills=(".codex/skills/.system/*",), plugin_cli="codex"),
    App("cursor", "Grok Build (was Cursor)", ("/Applications/Grok Build.app", "/Applications/Cursor.app"), "Restart Grok Build",
        skills=(".cursor/skills",), skills_reads=(".agents/skills", ".claude/skills", ".codex/skills"),
        project_skills=(".cursor/skills",), project_skills_reads=(".agents/skills", ".claude/skills", ".codex/skills"),
        mcp=McpFile(".cursor/mcp.json", "mcpServers"), project_mcp=McpFile(".cursor/mcp.json", "mcpServers"),
        agents=(".cursor/agents",), commands=(".cursor/commands",), rules=(".cursor/rules",), hooks=(".cursor/hooks.json",),
        builtin_skills=(".cursor/skills-cursor/*", ".cursor/skills-cursor/.kits/*"),
        extensions=".cursor/extensions",
        extension_cli=("/Applications/Grok Build.app/Contents/Resources/app/bin/cursor", "/Applications/Cursor.app/Contents/Resources/app/bin/cursor")),
    App("grok", "Grok CLI", ("~/.local/bin/grok", "~/.grok/bin/grok"), "Start a new Grok session",
        skills=(".grok/skills",), skills_reads=(".agents/skills", ".claude/skills", ".cursor/skills"),
        project_skills=(".grok/skills",), project_skills_reads=(".agents/skills", ".claude/skills", ".cursor/skills"),
        mcp=McpFile(".grok/config.toml", "mcp_servers"), project_mcp=McpFile(".grok/config.toml", "mcp_servers"),
        mcp_reads=(".claude.json", ".cursor/mcp.json"), project_mcp_reads=(".mcp.json", ".cursor/mcp.json"), toggle="enabled",
        agents=(".grok/agents",), commands=(".grok/commands",), hooks=(".grok/hooks/*.json",),
        builtin_skills=(".grok/bundled/skills/*",), plugin_cli="grok"),
    App("antigravity", "Antigravity", ("/Applications/Antigravity.app", "/Applications/Antigravity IDE.app", "~/.local/bin/agy"),
        "Restart Antigravity",
        skills=(".gemini/config/skills",), skills_reads=(".agents/skills",), project_skills=(".agents/skills",),
        mcp=McpFile(".gemini/config/mcp_config.json", "mcpServers"), project_mcp=McpFile(".agents/mcp_config.json", "mcpServers"),
        mcp_style="antigravity", transports=("stdio", "http"), toggle="disabled",
        agents=(".gemini/config/agents",), rules=(".gemini/config/rules",), hooks=(".gemini/config/hooks.json",),
        builtin_skills=(".gemini/antigravity/builtin/skills/*", ".gemini/antigravity-cli/builtin/skills/*", ".gemini/antigravity-ide/builtin/skills/*"),
        extensions=".antigravity-ide/extensions",
        extension_cli=("/Applications/Antigravity IDE.app/Contents/Resources/app/bin/antigravity-ide",), plugin_cli="agy"),
    App("vscode", "VS Code (Copilot)", ("/Applications/Visual Studio Code.app",), "Reload the VS Code window",
        skills=(".copilot/skills",), skills_reads=(".claude/skills", ".agents/skills"),
        project_skills=(".github/skills",), project_skills_reads=(".claude/skills", ".agents/skills"),
        mcp=McpFile(f"{SUPPORT}/Code/User/mcp.json", "servers"), project_mcp=McpFile(".vscode/mcp.json", "servers"), mcp_style="vscode",
        agents=(".copilot/agents",), hooks=(".copilot/hooks/*.json",), extensions=".vscode/extensions",
        extension_cli=("/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code",),
        extra={"more_mcp": (McpFile(".copilot/mcp-config.json", "mcpServers"),)}),
    App("opencode", "OpenCode", ("~/.opencode/bin/opencode",), "Start a new OpenCode session",
        skills=(".config/opencode/skills",), skills_reads=(".claude/skills", ".agents/skills"),
        project_skills=(".opencode/skills",), project_skills_reads=(".claude/skills", ".agents/skills"),
        mcp=McpFile(".config/opencode/opencode.json", "mcp"), project_mcp=McpFile("opencode.json", "mcp"),
        mcp_style="opencode", transports=("stdio", "http"), toggle="disabled",
        agents=(".config/opencode/agents",), commands=(".config/opencode/commands",)),
    App("perplexity", "Perplexity", ("/Applications/Perplexity.app",), skills=(".perplexity/skills",), extra={"no_deploy": True}),
    App("buzz", "Buzz", ("/Applications/Buzz.app",), skills=(".buzz/.agents/skills",), extra={"no_deploy": True}),
    App("xcode", "Xcode (Codex)", ("/Applications/Xcode.app",)),
    App("gemini-cli", "Gemini CLI", ("/opt/homebrew/bin/gemini", "~/.local/bin/gemini"), "Start a new Gemini session",
        skills=(".gemini/skills",), project_skills=(".gemini/skills",),
        mcp=McpFile(".gemini/settings.json", "mcpServers"), project_mcp=McpFile(".gemini/settings.json", "mcpServers"),
        mcp_style="gemini", hooks=(".gemini/settings.json",)),
    App("factory", "Factory", ("/opt/homebrew/bin/droid", "~/.local/bin/droid", "/Applications/Factory.app"), "Restart Factory",
        skills=(".factory/skills",), project_skills=(".factory/skills",),
        mcp=McpFile(".factory/mcp.json", "mcpServers"), project_mcp=McpFile(".factory/mcp.json", "mcpServers"), mcp_style="claude",
        toggle="disabled", hooks=(".factory/hooks.json",)),
    App("kiro", "Kiro", ("/Applications/Kiro.app", "~/.local/bin/kiro-cli"), "Restart Kiro",
        skills=(".kiro/skills",), project_skills=(".kiro/skills",),
        mcp=McpFile(".kiro/settings/mcp.json", "mcpServers"), project_mcp=McpFile(".kiro/settings/mcp.json", "mcpServers"),
        toggle="disabled", hooks=(".kiro/hooks/*.json",)),
    App("codestudio", "CodeStudio", ("/Applications/CodeStudio.app", "/Applications/Code Studio.app"), skills=(".codestudio/skills",)),
)
# On Ubuntu an app is there when one of these commands works or its name is in the app menu. Apps that only exist on a Mac are left out.
ON_LINUX: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "claude-code": (("claude", "~/.claude/local/claude"), ()), "claude-desktop": (("claude-desktop",), ("claude", "claude desktop")), "codex": (("codex", "chatgpt"), ("chatgpt", "codex")),
    "cursor": (("cursor",), ("cursor", "grok build")), "grok": (("grok",), ()), "antigravity": (("antigravity", "antigravity-ide", "agy"), ("antigravity", "antigravity ide", "google antigravity")),
    "vscode": (("code",), ("visual studio code",)), "opencode": (("opencode",), ("opencode",)), "gemini-cli": (("gemini",), ()), "factory": (("droid",), ("factory",)), "kiro": (("kiro", "kiro-cli"), ("kiro",)),
}
if system.LINUX:
    _EDITORS = {"cursor": ("cursor",), "antigravity": ("antigravity-ide", "antigravity"), "vscode": ("code",)}
    APPS = tuple(replace(app, probes=ON_LINUX[app.id][0], extension_cli=_EDITORS.get(app.id, ())) for app in APPS if app.id in ON_LINUX)
BY_ID = {app.id: app for app in APPS}


def installed(app: App) -> bool:
    if system.LINUX:
        return any(which(c) for c in app.probes) or bool(desktop_files.names() & set(ON_LINUX[app.id][1]))
    for probe in app.probes:
        if (Path(probe) if probe.startswith("/") else P.expand(probe)).exists():
            return True
        if P.expand(probe.lstrip("/")).exists() if probe.startswith("/Applications/") else which(os.path.basename(probe)):          # in your own Applications folder, or put somewhere else by another installer
            return True
    return False


def readers(folder: str, *, project: bool) -> list[dict[str, str]]:
    """Apps that load skills from this folder (relative path), own folders first."""
    direct, also = [], []
    for app in APPS:
        own = app.project_skills if project else app.skills
        more = app.project_skills_reads if project else app.skills_reads
        if folder in own:
            direct.append({"id": app.id, "how": "own"})
        elif folder in more:
            also.append({"id": app.id, "how": "also"})
    return direct + also


def mcp_readers(path: str, *, project: bool) -> list[dict[str, str]]:
    direct, also = [], []
    for app in APPS:
        own = app.project_mcp if project else app.mcp
        extra = () if project else app.extra.get("more_mcp", ())
        if (own and own.path == path) or any(m.path == path for m in extra):
            direct.append({"id": app.id, "how": "own"})
        elif path in (app.project_mcp_reads if project else app.mcp_reads):
            also.append({"id": app.id, "how": "also"})
    return direct + also


# ---------------------------------------------------------------- MCP entries
def canonical(entry: dict[str, Any]) -> dict[str, Any]:
    """One shape for every app's MCP entry. Holds secrets: never send it to the browser."""
    command, args = entry.get("command"), rows(entry.get("args"))
    if isinstance(command, list):
        command, args = (command[0] if command else None), [*command[1:], *args]
    command, url = command and str(command), entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl")
    kind = str(entry.get("type") or entry.get("transport") or "").lower()
    if command:
        transport = "stdio"
    elif kind == "sse":
        transport = "sse"
    else:
        transport = "http"
    return {
        "transport": transport,
        "command": command,
        "args": [str(a) for a in args],
        "env": table(entry.get("env") or entry.get("environment")),
        "url": url and str(url),
        "headers": table(entry.get("headers") or entry.get("http_headers")),
        "cwd": entry.get("cwd"),
        "enabled": not (entry.get("disabled") is True or entry.get("enabled") is False),
    }


KNOWN_KEYS = {"type", "transport", "command", "args", "env", "environment", "url", "serverUrl", "httpUrl", "headers", "http_headers",
              "cwd", "enabled", "disabled"}


def native(app: App, server: dict[str, Any]) -> dict[str, Any]:
    """Turn a canonical entry into what this app's config file expects."""
    style, stdio = app.mcp_style, server["transport"] == "stdio"
    out: dict[str, Any] = {}
    if style == "opencode":
        if stdio:
            out = {"type": "local", "command": [server["command"], *server["args"]]}
            if server["env"]:
                out["environment"] = server["env"]
        else:
            out = {"type": "remote", "url": server["url"]}
            if server["headers"]:
                out["headers"] = server["headers"]
        return out
    if style in ("claude", "vscode"):
        out["type"] = server["transport"]
    if stdio:
        out["command"] = server["command"]
        if server["args"]:
            out["args"] = server["args"]
        if server["env"]:
            out["env"] = server["env"]
        if server.get("cwd") and style in ("codex", "vscode", "antigravity"):
            out["cwd"] = server["cwd"]
        return out
    url_key = {"antigravity": "serverUrl", "gemini": "url" if server["transport"] == "sse" else "httpUrl"}.get(style, "url")
    out[url_key] = server["url"]
    if style == "gemini" and server["transport"] == "sse":
        out["type"] = "sse"                                  # or it would be read back as the newer kind
    if server["headers"]:
        out["http_headers" if style == "codex" else "headers"] = server["headers"]
    return out


def public_mcp(entry: dict[str, Any]) -> dict[str, Any]:
    """What the browser may see of an MCP entry: names of settings, never their values."""
    VAULT.learn_entry(entry)
    server = canonical(entry)
    return {
        "transport": server["transport"],
        "command": hide(str(server["command"])) if server["command"] else None,
        "args": safe_args(server["args"]),
        "url": safe_url(str(server["url"])) if server["url"] else None,
        "env": sorted(server["env"]),
        "headers": sorted(server["headers"]),
        "other": sorted(set(entry) - KNOWN_KEYS),
    }


def has_private_values(server: dict[str, Any]) -> bool:
    from .redact import looks_secret, sensitive_name
    if any(sensitive_name(k) or looks_secret(str(v)) for k, v in [*server["env"].items(), *server["headers"].items()]):
        return True
    if safe_args(server["args"]) != server["args"]:
        return True
    return bool(server["url"]) and safe_url(server["url"]) != server["url"]


_MORE = (".npm-global/bin", ".nvm/versions/node/*/bin", ".volta/bin", ".local/share/mise/shims", ".asdf/shims", "Library/pnpm", ".local/share/pnpm", ".yarn/bin")          # where version managers and other installers put commands


# On a Mac these are only stand-ins until somebody installs Apple's command line tools. Starting one then opens a window that offers to do that.
_STAND_INS = {"git", "python3", "pip3", "swift", "swiftc", "clang", "cc", "gcc", "make", "xcrun", "xcodebuild"}


def _stand_in(path: str) -> bool:
    """`xcode-select` looks in the same places. A link to a folder that is gone does not count."""
    return not system.LINUX and os.path.dirname(path) == "/usr/bin" and os.path.basename(path) in _STAND_INS and not any(
        place and os.path.isdir(place) for place in (os.environ.get("DEVELOPER_DIR"), "/var/db/xcode_select_link", "/Applications/Xcode.app/Contents/Developer", "/Library/Developer/CommandLineTools"))


def which(command: str) -> str | None:
    """Find a command the way a login shell would, even when the panel was started with a short PATH."""
    found = _which(command)
    return None if found and _stand_in(found) else found


def _which(command: str) -> str | None:
    if command.startswith(("/", "~")):
        path = P.expand(command) if command.startswith("~") else Path(command)
        return str(path) if path.exists() else None
    found = shutil.which(command)
    if found and not _stand_in(found):
        return found
    for folder in (*system.BIN, "~/.local/bin", "~/.cargo/bin", "~/.bun/bin", "~/go/bin", "~/.opencode/bin",
                   "~/.dotnet/tools", "~/.deno/bin", "~/.docker/bin", "/usr/bin", "/bin"):
        path = (P.expand(folder) if folder.startswith("~") else Path(folder)) / command
        if path.exists():
            return str(path)
    for pattern in _MORE:
        if found := max(P.home.glob(f"{pattern}/{command}"), key=lambda p: [int(n) for n in re.findall(r"\d+", str(p))], default=None):
            return str(found)
    return None
