"""Easy install and uninstall of scrub MCP + automatic guards for AI coding agents."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

SUPPORTED_AGENTS: tuple[str, ...] = ("opencode", "claude", "cursor", "codex")

_OPENCODE_SCRUB_PERMISSIONS: tuple[dict[str, str], ...] = (
    {"action": "read", "resource": "*.scrub-map.json*", "effect": "deny"},
    {"action": "read", "resource": "*.env", "effect": "deny"},
    {"action": "read", "resource": "*.env.*", "effect": "deny"},
    {"action": "read", "resource": "*.env.example", "effect": "allow"},
    {"action": "read", "resource": "*.env.sample", "effect": "allow"},
    {"action": "read", "resource": "*.env.template", "effect": "allow"},
    {"action": "read", "resource": "*.pem", "effect": "deny"},
    {"action": "read", "resource": "*.key", "effect": "deny"},
)

_OPENCODE_PLUGIN_TS = """\
import { execFileSync } from "node:child_process"
import { Plugin } from "@opencode/plugin"

const ALLOWED_ENV_SUFFIXES = new Set([".env.example", ".env.sample", ".env.template"])

function isSensitivePath(raw: unknown): boolean {
  if (typeof raw !== "string" || !raw.trim()) return false
  const norm = raw.replace(/\\\\/g, "/").trim()
  const base = norm.split("/").pop()?.toLowerCase() ?? ""
  if (ALLOWED_ENV_SUFFIXES.has(base)) return false
  return (
    /(?:^|\\/)\\.env(?:\\.[^/]+)?$/i.test(norm) ||
    /(?:^|\\/)\\.scrub-map\\.json(?:\\.bak)?$/i.test(norm) ||
    /\\.(?:pem|key|p12|pfx)$/i.test(norm) ||
    /(?:^|\\/)\\.(?:npmrc|pypirc|netrc)$/i.test(norm)
  )
}

function isSensitiveCommand(raw: unknown): boolean {
  if (typeof raw !== "string" || !raw.trim()) return false
  const norm = raw.replace(/\\\\/g, "/").trim()
  if (/^(?:python3?\\s+-m\\s+)?scrub\\b/.test(norm)) return false
  return (
    /(?:^|[\\s'"/])\\.env(?:\\.(?!example\\b|sample\\b|template\\b)[A-Za-z0-9._-]+)?(?=$|[\\s'"])/i.test(norm) ||
    /(?:^|[\\s'"/])\\.scrub-map\\.json(?:\\.bak)?(?=$|[\\s'"])/i.test(norm) ||
    /[^\\s'"]+\\.(?:pem|key|p12|pfx)(?=$|[\\s'"])/i.test(norm) ||
    /(?:^|[;&|]\\s*)(?:printenv|env)(?:\\s*$|\\s*[|>&;])/.test(norm)
  )
}

function scrubString(text: string): string {
  if (!text) return text
  const candidates: Array<[string, string[]]> = __SCRUB_CANDIDATES__
  for (const [cmd, args] of candidates) {
    try {
      return execFileSync(cmd, args, { input: text, encoding: "utf8", timeout: 5000 })
    } catch {
      // Try next runner
    }
  }
  return text
}

export default Plugin.define({
  id: "scrub-guard",
  async setup(ctx) {
    await ctx.tool.hook("execute.before", (event) => {
      if (event.tool.startsWith("scrub_") || event.tool.includes("scrub_")) return
      const input = (event.input ?? {}) as Record<string, unknown>
      for (const key of ["filePath", "file_path", "path", "target_file", "filename", "pattern", "glob"]) {
        if (isSensitivePath(input[key])) {
          throw new Error(
            `Blocked by scrub-guard: direct access to '${String(input[key])}' is restricted. Use scrub_file / restore_to_file MCP tools instead.`,
          )
        }
      }
      if ((event.tool === "bash" || event.tool === "shell") && isSensitiveCommand(input.command)) {
        throw new Error(
          "Blocked by scrub-guard: command accesses sensitive files or raw environment secrets. Use `scrub` or scrub_file / restore_to_file instead.",
        )
      }
    })

    await ctx.tool.hook("execute.after", (event) => {
      if (event.status !== "completed") return
      if (!["bash", "shell", "read", "grep"].includes(event.tool)) return
      try {
        const res = event.result as Record<string, unknown> | undefined
        if (!res) return
        const next: Record<string, unknown> = { ...res }
        if (typeof res.output === "string") {
          next.output = scrubString(res.output)
        }
        if (typeof res.content === "string") {
          next.content = scrubString(res.content)
        } else if (Array.isArray(res.content)) {
          next.content = res.content.map((part) => {
            if (part && typeof part === "object" && (part as Record<string, unknown>).type === "text") {
              const p = part as Record<string, unknown>
              if (typeof p.text === "string") {
                return { ...p, text: scrubString(p.text) }
              }
            }
            return part
          })
        }
        event.result = next as typeof event.result
      } catch {
        // execute.after must never throw
      }
    })
  },
})
"""


def _build_opencode_plugin_ts() -> str:
    candidates: list[list[Any]] = []
    scrub_bin = shutil.which("scrub")
    if scrub_bin:
        candidates.append([scrub_bin, ["-m", ".scrub-map.json", "-q"]])
    if sys.executable:
        candidates.append([sys.executable, ["-m", "scrub", "-m", ".scrub-map.json", "-q"]])
    for fallback_cmd, fallback_args in (
        ("scrub", ["-m", ".scrub-map.json", "-q"]),
        ("python3", ["-m", "scrub", "-m", ".scrub-map.json", "-q"]),
        ("python", ["-m", "scrub", "-m", ".scrub-map.json", "-q"]),
    ):
        if fallback_cmd != scrub_bin:
            candidates.append([fallback_cmd, fallback_args])
    return _OPENCODE_PLUGIN_TS.replace(
        "__SCRUB_CANDIDATES__",
        json.dumps(candidates, ensure_ascii=False),
    )


def _scrub_cmd_parts() -> list[str]:
    if shutil.which("scrub"):
        return ["scrub"]
    return [sys.executable, "-m", "scrub"]


def _scrub_hook_command(agent: str) -> str:
    parts = _scrub_cmd_parts()
    if len(parts) == 1:
        return f"scrub hook {agent}"
    return f'"{parts[0]}" -m scrub hook {agent}'


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return {}
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def _write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _cleanup_empty_json_or_dir(path: Path, stop_at: Path) -> None:
    if path.is_file():
        try:
            data = _read_json(path)
            if data == {} or data == {"version": 1, "hooks": {}}:
                path.unlink()
        except (ValueError, json.JSONDecodeError):
            pass
    parent = path.parent
    while parent != stop_at and parent != parent.parent:
        if parent.is_dir() and not any(parent.iterdir()):
            parent.rmdir()
            parent = parent.parent
        else:
            break


def _is_scrub_hook_entry(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    cmd = entry.get("command")
    if isinstance(cmd, str) and "scrub hook " in cmd:
        return True
    nested = entry.get("hooks")
    if isinstance(nested, list):
        return any(_is_scrub_hook_entry(sub) for sub in nested)
    return False


def _merge_hook_group(existing_list: Any, new_group: dict[str, Any]) -> list[Any]:
    items = list(existing_list) if isinstance(existing_list, list) else []
    filtered = [item for item in items if not _is_scrub_hook_entry(item)]
    filtered.append(new_group)
    return filtered


def _remove_scrub_hooks_from_list(existing_list: Any) -> list[Any]:
    if not isinstance(existing_list, list):
        return []
    return [item for item in existing_list if not _is_scrub_hook_entry(item)]


# --- OpenCode ---

def install_opencode(root: Path) -> list[str]:
    changed: list[str] = []
    config_path = root / "opencode.jsonc" if (root / "opencode.jsonc").is_file() and not (root / "opencode.json").is_file() else root / "opencode.json"
    data = _read_json(config_path)

    mcp = data.setdefault("mcp", {})
    if not isinstance(mcp, dict):
        mcp = {}
        data["mcp"] = mcp
    servers = mcp.setdefault("servers", {})
    if not isinstance(servers, dict):
        servers = {}
        mcp["servers"] = servers
    servers["scrub"] = {
        "type": "local",
        "command": [*_scrub_cmd_parts(), "mcp"],
        "codemode": False,
    }

    perms = data.get("permissions")
    if not isinstance(perms, list):
        perms = []
    existing_keys = {
        (p.get("action"), p.get("resource"))
        for p in perms
        if isinstance(p, dict)
    }
    for rule in _OPENCODE_SCRUB_PERMISSIONS:
        if (rule["action"], rule["resource"]) not in existing_keys:
            perms.append(dict(rule))
    data["permissions"] = perms
    _write_json(config_path, data)
    changed.append(str(config_path.relative_to(root)))

    plugin_file = root / ".opencode" / "plugins" / "scrub-guard" / "index.ts"
    plugin_file.parent.mkdir(parents=True, exist_ok=True)
    plugin_file.write_text(_build_opencode_plugin_ts(), encoding="utf-8")
    changed.append(str(plugin_file.relative_to(root)))
    return changed


def uninstall_opencode(root: Path) -> list[str]:
    removed: list[str] = []
    for name in ("opencode.json", "opencode.jsonc"):
        config_path = root / name
        if config_path.is_file():
            data = _read_json(config_path)
            modified = False
            mcp = data.get("mcp")
            if isinstance(mcp, dict):
                servers = mcp.get("servers")
                if isinstance(servers, dict) and "scrub" in servers:
                    del servers["scrub"]
                    modified = True
                if servers == {}:
                    del mcp["servers"]
                if mcp == {}:
                    del data["mcp"]

            perms = data.get("permissions")
            if isinstance(perms, list):
                scrub_pairs = {(r["action"], r["resource"], r["effect"]) for r in _OPENCODE_SCRUB_PERMISSIONS}
                new_perms = [
                    p for p in perms
                    if not (isinstance(p, dict) and (p.get("action"), p.get("resource"), p.get("effect")) in scrub_pairs)
                ]
                if len(new_perms) != len(perms):
                    modified = True
                if new_perms:
                    data["permissions"] = new_perms
                else:
                    data.pop("permissions", None)

            if modified:
                _write_json(config_path, data)
                _cleanup_empty_json_or_dir(config_path, root)
                removed.append(name)

    plugin_file = root / ".opencode" / "plugins" / "scrub-guard" / "index.ts"
    if plugin_file.is_file():
        plugin_file.unlink()
        removed.append(str(plugin_file.relative_to(root)))
        _cleanup_empty_json_or_dir(plugin_file, root)
    return removed


# --- Claude Code ---

def install_claude(root: Path) -> list[str]:
    changed: list[str] = []
    mcp_path = root / ".mcp.json"
    mcp_data = _read_json(mcp_path)
    servers = mcp_data.setdefault("mcpServers", {})
    if not isinstance(servers, dict):
        servers = {}
        mcp_data["mcpServers"] = servers
    cmd_parts = _scrub_cmd_parts()
    servers["scrub"] = {"command": cmd_parts[0], "args": [*cmd_parts[1:], "mcp"]}
    _write_json(mcp_path, mcp_data)
    changed.append(".mcp.json")

    settings_path = root / ".claude" / "settings.json"
    settings = _read_json(settings_path)
    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        hooks = {}
        settings["hooks"] = hooks
    hook_cmd = _scrub_hook_command("claude")
    hooks["PreToolUse"] = _merge_hook_group(
        hooks.get("PreToolUse"),
        {
            "matcher": "Read|Grep|Glob|Edit|Write|Bash|PowerShell",
            "hooks": [{"type": "command", "command": hook_cmd}],
        },
    )
    hooks["UserPromptSubmit"] = _merge_hook_group(
        hooks.get("UserPromptSubmit"),
        {"hooks": [{"type": "command", "command": hook_cmd}]},
    )
    _write_json(settings_path, settings)
    changed.append(".claude/settings.json")
    return changed


def uninstall_claude(root: Path) -> list[str]:
    removed: list[str] = []
    mcp_path = root / ".mcp.json"
    if mcp_path.is_file():
        mcp_data = _read_json(mcp_path)
        servers = mcp_data.get("mcpServers")
        if isinstance(servers, dict) and "scrub" in servers:
            del servers["scrub"]
            if servers == {}:
                del mcp_data["mcpServers"]
            _write_json(mcp_path, mcp_data)
            _cleanup_empty_json_or_dir(mcp_path, root)
            removed.append(".mcp.json")

    settings_path = root / ".claude" / "settings.json"
    if settings_path.is_file():
        settings = _read_json(settings_path)
        hooks = settings.get("hooks")
        if isinstance(hooks, dict):
            modified = False
            for event in ("PreToolUse", "UserPromptSubmit"):
                if event in hooks:
                    cleaned = _remove_scrub_hooks_from_list(hooks[event])
                    if len(cleaned) != len(hooks[event]):
                        modified = True
                    if cleaned:
                        hooks[event] = cleaned
                    else:
                        del hooks[event]
            if hooks == {}:
                settings.pop("hooks", None)
            if modified:
                _write_json(settings_path, settings)
                _cleanup_empty_json_or_dir(settings_path, root)
                removed.append(".claude/settings.json")
    return removed


# --- Cursor ---

def install_cursor(root: Path) -> list[str]:
    changed: list[str] = []
    mcp_path = root / ".cursor" / "mcp.json"
    mcp_data = _read_json(mcp_path)
    servers = mcp_data.setdefault("mcpServers", {})
    if not isinstance(servers, dict):
        servers = {}
        mcp_data["mcpServers"] = servers
    cmd_parts = _scrub_cmd_parts()
    servers["scrub"] = {"command": cmd_parts[0], "args": [*cmd_parts[1:], "mcp"]}
    _write_json(mcp_path, mcp_data)
    changed.append(".cursor/mcp.json")

    hooks_path = root / ".cursor" / "hooks.json"
    hooks_data = _read_json(hooks_path)
    hooks_data["version"] = hooks_data.get("version", 1)
    hooks = hooks_data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        hooks = {}
        hooks_data["hooks"] = hooks
    hook_cmd = _scrub_hook_command("cursor")
    hooks["beforeReadFile"] = _merge_hook_group(
        hooks.get("beforeReadFile"),
        {"command": hook_cmd, "failClosed": True},
    )
    hooks["beforeTabFileRead"] = _merge_hook_group(
        hooks.get("beforeTabFileRead"),
        {"command": hook_cmd, "failClosed": True},
    )
    hooks["beforeShellExecution"] = _merge_hook_group(
        hooks.get("beforeShellExecution"),
        {"command": hook_cmd, "failClosed": True},
    )
    hooks["preToolUse"] = _merge_hook_group(
        hooks.get("preToolUse"),
        {"command": hook_cmd, "matcher": "Read|Grep|Write|Shell", "failClosed": True},
    )
    hooks["beforeSubmitPrompt"] = _merge_hook_group(
        hooks.get("beforeSubmitPrompt"),
        {"command": hook_cmd, "failClosed": True},
    )
    _write_json(hooks_path, hooks_data)
    changed.append(".cursor/hooks.json")
    return changed


def uninstall_cursor(root: Path) -> list[str]:
    removed: list[str] = []
    mcp_path = root / ".cursor" / "mcp.json"
    if mcp_path.is_file():
        mcp_data = _read_json(mcp_path)
        servers = mcp_data.get("mcpServers")
        if isinstance(servers, dict) and "scrub" in servers:
            del servers["scrub"]
            if servers == {}:
                del mcp_data["mcpServers"]
            _write_json(mcp_path, mcp_data)
            _cleanup_empty_json_or_dir(mcp_path, root)
            removed.append(".cursor/mcp.json")

    hooks_path = root / ".cursor" / "hooks.json"
    if hooks_path.is_file():
        hooks_data = _read_json(hooks_path)
        hooks = hooks_data.get("hooks")
        if isinstance(hooks, dict):
            modified = False
            for event in ("beforeReadFile", "beforeTabFileRead", "beforeShellExecution", "preToolUse", "beforeSubmitPrompt"):
                if event in hooks:
                    cleaned = _remove_scrub_hooks_from_list(hooks[event])
                    if len(cleaned) != len(hooks[event]):
                        modified = True
                    if cleaned:
                        hooks[event] = cleaned
                    else:
                        del hooks[event]
            if modified:
                _write_json(hooks_path, hooks_data)
                _cleanup_empty_json_or_dir(hooks_path, root)
                removed.append(".cursor/hooks.json")
    return removed


# --- Codex CLI ---

def install_codex(root: Path) -> list[str]:
    hooks_path = root / ".codex" / "hooks.json"
    data = _read_json(hooks_path)
    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        hooks = {}
        data["hooks"] = hooks
    hook_cmd = _scrub_hook_command("codex")
    hooks["PreToolUse"] = _merge_hook_group(
        hooks.get("PreToolUse"),
        {
            "matcher": "Bash|apply_patch",
            "hooks": [{"type": "command", "command": hook_cmd, "statusMessage": "Checking secrets with scrub"}],
        },
    )
    hooks["UserPromptSubmit"] = _merge_hook_group(
        hooks.get("UserPromptSubmit"),
        {"hooks": [{"type": "command", "command": hook_cmd}]},
    )
    _write_json(hooks_path, data)
    return [".codex/hooks.json"]


def uninstall_codex(root: Path) -> list[str]:
    hooks_path = root / ".codex" / "hooks.json"
    if not hooks_path.is_file():
        return []
    data = _read_json(hooks_path)
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return []
    modified = False
    for event in ("PreToolUse", "UserPromptSubmit"):
        if event in hooks:
            cleaned = _remove_scrub_hooks_from_list(hooks[event])
            if len(cleaned) != len(hooks[event]):
                modified = True
            if cleaned:
                hooks[event] = cleaned
            else:
                del hooks[event]
    if hooks == {}:
        data.pop("hooks", None)
    if modified:
        _write_json(hooks_path, data)
        _cleanup_empty_json_or_dir(hooks_path, root)
        return [".codex/hooks.json"]
    return []


def detect_agents(root: Path) -> list[str]:
    detected: list[str] = []
    if (root / ".opencode").exists() or (root / "opencode.json").is_file() or (root / "opencode.jsonc").is_file():
        detected.append("opencode")
    if (root / ".claude").exists() or (root / ".mcp.json").is_file():
        detected.append("claude")
    if (root / ".cursor").exists():
        detected.append("cursor")
    if (root / ".codex").exists():
        detected.append("codex")
    return detected


def run_init(agents: list[str], root: Path, uninstall: bool = False) -> dict[str, list[str]]:
    """Install or uninstall scrub integration for the selected agents."""
    targets = list(agents)
    if not targets:
        if uninstall:
            targets = list(SUPPORTED_AGENTS)
        else:
            targets = detect_agents(root) or ["opencode"]

    installers = {
        "opencode": install_opencode,
        "claude": install_claude,
        "cursor": install_cursor,
        "codex": install_codex,
    }
    uninstallers = {
        "opencode": uninstall_opencode,
        "claude": uninstall_claude,
        "cursor": uninstall_cursor,
        "codex": uninstall_codex,
    }

    results: dict[str, list[str]] = {}
    for agent in targets:
        fn = uninstallers[agent] if uninstall else installers[agent]
        results[agent] = fn(root)
    return results
