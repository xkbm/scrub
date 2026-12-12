"""Easy install and uninstall of the scrub MCP server + automatic guard for OpenCode."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

from .config import (
    ConfigError,
    apply_overrides,
    global_config_path,
    load_settings,
    project_config_path,
    resolve_vault_path,
    secure_overrides,
    write_config,
)

# OpenCode applies the last matching permission, so allows follow their denies.
# `*` also matches `/` in OpenCode patterns, so "*" prefixes cover any directory.
_SECRET_SUFFIXES = (
    "*.scrub-map.json*",
    "*.env",
    "*.env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.npmrc",
    "*.pypirc",
    "*.netrc",
    "*.scrubconfig.json",
    "*/vault.json",
    "vault.json",
    "*/vault.bin",
    "vault.bin",
    "*/plugins/scrub-guard/*",
    "*/opencode.json",
    "*/opencode.jsonc",
)
_OPENCODE_SCRUB_PERMISSIONS: tuple[dict[str, str], ...] = (
    *({"action": "read", "resource": p, "effect": "deny"} for p in _SECRET_SUFFIXES),
    {"action": "read", "resource": "*.env.example", "effect": "allow"},
    {"action": "read", "resource": "*.env.sample", "effect": "allow"},
    {"action": "read", "resource": "*.env.template", "effect": "allow"},
    *({"action": "edit", "resource": p, "effect": "deny"} for p in _SECRET_SUFFIXES),
    {"action": "edit", "resource": "*.env.example", "effect": "allow"},
    {"action": "edit", "resource": "*.env.sample", "effect": "allow"},
    {"action": "edit", "resource": "*.env.template", "effect": "allow"},
)

_OPENCODE_PLUGIN_TS = """\
import { execFileSync } from "node:child_process"
import { readFileSync, statSync } from "node:fs"
import { Plugin } from "@opencode/plugin"

const SCRUB_ROOT: string | null = __SCRUB_ROOT__
const SANITIZER = __SCRUB_SANITIZER__
// For a global installation, OpenCode supplies the active project directory
// through ctx.location. For a project installation, the embedded root is
// already the correct workspace.
let WORKSPACE_ROOT: string = SCRUB_ROOT ?? process.cwd()
const POLICY = __SCRUB_POLICY__ as {
  blocked_paths: string[]
  allowed_paths: string[]
  blocked_commands: string[]
  protected_paths: string[]
  scrub_tool_outputs: boolean
  fail_closed: boolean
}

function globToRegExp(glob: string): RegExp {
  let out = ""
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i]
    if (ch === "*" && glob[i + 1] === "*") {
      if (glob[i + 2] === "/") {
        out += "(?:.*/)?"
        i += 2
      } else {
        out += ".*"
        i++
      }
    } else if (ch === "*") {
      out += "[^/]*"
    } else if (ch === "?") {
      out += "[^/]"
    } else {
      out += ch.replace(/[.+^${}()|[\\]\\\\]/g, "\\\\$&")
    }
  }
  return new RegExp(`^${out}$`, "i")
}

const blockedPaths = POLICY.blocked_paths.map(globToRegExp)
const allowedPaths = POLICY.allowed_paths.map(globToRegExp)
const protectedPaths = POLICY.protected_paths.map(globToRegExp)
const blockedCommands = POLICY.blocked_commands.map((pattern) => new RegExp(pattern, "i"))

function normalize(raw: string): string {
  return raw.replace(/\\\\/g, "/").replace(/\\/+/g, "/").trim()
}

function matchesAny(patterns: RegExp[], raw: string): boolean {
  const norm = normalize(raw)
  const base = norm.split("/").pop() ?? ""
  return patterns.some((pattern) => pattern.test(norm) || pattern.test(base))
}

function isSensitivePath(raw: unknown): boolean {
  if (typeof raw !== "string" || !raw.trim()) return false
  if (matchesAny(allowedPaths, raw)) return false
  return matchesAny(blockedPaths, raw) || matchesAny(protectedPaths, raw)
}

function isSensitiveCommand(raw: unknown): boolean {
  if (typeof raw !== "string" || !raw.trim()) return false
  const norm = normalize(raw)
  return blockedCommands.some((pattern) => pattern.test(norm))
}

// A scrub map holds the original values in clear text, whatever its name is.
function looksLikeScrubMap(raw: unknown): boolean {
  if (typeof raw !== "string" || !raw.trim()) return false
  try {
    const stats = statSync(raw)
    if (!stats.isFile() || stats.size > 4 * 1024 * 1024) return false
    const parsed = JSON.parse(readFileSync(raw, "utf8"))
    return (
      parsed !== null &&
      typeof parsed === "object" &&
      parsed.mapping !== null &&
      typeof parsed.mapping === "object"
    )
  } catch {
    return false
  }
}

function scrubString(text: string): string {
  if (!text) return text
  const candidates: Array<[string, string[]]> = __SCRUB_CANDIDATES__
  for (const [cmd, args] of candidates) {
    try {
      return execFileSync(cmd, args, {
        input: text,
        encoding: "utf8",
        timeout: SANITIZER === "broker" ? 30000 : 5000,
        maxBuffer: 16 * 1024 * 1024,
        cwd: WORKSPACE_ROOT,
      })
    } catch {
      // Try next runner
    }
  }
  if (POLICY.fail_closed === false) return text
  return "[scrub-guard] output withheld: sanitizer unavailable"
}

function scrubValue(value: unknown, cache: Map<string, string>, depth = 0): unknown {
  if (depth > 8) return value
  if (typeof value === "string") {
    const cached = cache.get(value)
    if (cached !== undefined) return cached
    const scrubbed = scrubString(value)
    cache.set(value, scrubbed)
    return scrubbed
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubValue(item, cache, depth + 1))
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {}
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      out[key] = scrubValue(child, cache, depth + 1)
    }
    return out
  }
  return value
}

export default Plugin.define({
  id: "scrub-guard",
  async setup(ctx) {
    // A global plugin is loaded once per OpenCode location. Use that
    // location as the workspace so the broker address and project config
    // always match the project currently being served.
    WORKSPACE_ROOT = ctx.location.directory ?? ctx.location.project?.canonical ?? WORKSPACE_ROOT

    await ctx.tool.hook("execute.before", (event) => {
      if (event.tool.startsWith("scrub_")) return
      const input = (event.input ?? {}) as Record<string, unknown>
      for (const key of [
        "filePath",
        "file_path",
        "path",
        "target_file",
        "filename",
        "pattern",
        "glob",
        "directory",
        "cwd",
      ]) {
        if (isSensitivePath(input[key])) {
          throw new Error(
            `Blocked by scrub-guard: access to '${String(input[key])}' is restricted. Use scrub_file / broker profiles instead.`,
          )
        }
        if (looksLikeScrubMap(input[key])) {
          throw new Error(
            `Blocked by scrub-guard: '${String(input[key])}' is a scrub map with the original values in clear text.`,
          )
        }
      }
      if (
        (event.tool === "bash" || event.tool === "shell") &&
        (isSensitiveCommand(input.command) || isSensitiveCommand(input.script))
      ) {
        throw new Error(
          "Blocked by scrub-guard: command accesses protected files, the vault, or raw environment secrets.",
        )
      }
    })

    await ctx.tool.hook("execute.after", (event) => {
      if (event.status !== "completed") return
      if (event.tool.startsWith("scrub_")) return
      if (!POLICY.scrub_tool_outputs) return
      try {
        const cache = new Map<string, string>()
        event.result = scrubValue(event.result, cache) as typeof event.result
      } catch {
        // execute.after must never throw
      }
    })
  },
})
"""


def _scrub_args(sanitizer: str) -> list[str]:
    if sanitizer == "broker":
        return ["sanitize"]
    return ["-m", ".scrub-map.json", "-q"]


def _build_opencode_plugin_ts(
    root: Path | None,
    settings: dict[str, Any] | None = None,
) -> str:
    effective = settings or load_settings(root, include_project=root is not None)
    security = effective["security"]
    sanitizer = str(security.get("sanitizer", "local"))
    plugin_args = _scrub_args(sanitizer)

    vault_path = resolve_vault_path(effective, root)
    vault_norm = str(vault_path).replace("\\", "/")
    blocked_paths = list(security.get("blocked_paths", []))
    blocked_paths.extend([vault_norm, vault_norm + "/**"])
    policy = {
        "blocked_paths": blocked_paths,
        "allowed_paths": list(security.get("allowed_paths", [])),
        "blocked_commands": list(security.get("blocked_commands", [])),
        "protected_paths": list(security.get("protected_paths", [])),
        "scrub_tool_outputs": bool(security.get("scrub_tool_outputs", True)),
        "fail_closed": bool(security.get("fail_closed", True)),
    }

    candidates: list[list[Any]] = []
    scrub_bin = shutil.which("scrub")
    if scrub_bin:
        candidates.append([scrub_bin, plugin_args])
    if sys.executable:
        candidates.append([sys.executable, ["-m", "scrub", *plugin_args]])
    for fallback_cmd in ("scrub", "python3", "python"):
        if fallback_cmd != scrub_bin:
            candidates.append([fallback_cmd, ["-m", "scrub", *plugin_args]])
    return (
        _OPENCODE_PLUGIN_TS.replace("__SCRUB_CANDIDATES__", json.dumps(candidates, ensure_ascii=False))
        .replace("__SCRUB_POLICY__", json.dumps(policy, ensure_ascii=False))
        .replace("__SCRUB_SANITIZER__", json.dumps(sanitizer, ensure_ascii=False))
        .replace("__SCRUB_ROOT__", json.dumps(str(root) if root is not None else None, ensure_ascii=False))
    )


def _scrub_cmd_parts() -> list[str]:
    # Absolute paths: OpenCode may not inherit the shell PATH that has `scrub`.
    found = shutil.which("scrub")
    if found:
        return [found]
    return [sys.executable, "-m", "scrub"]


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
            if data == {}:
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


# --- OpenCode ---

def opencode_global_dir() -> Path:
    override = os.environ.get("OPENCODE_CONFIG_DIR")
    if override and override.strip():
        return Path(override).expanduser().resolve()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg and xdg.strip():
        return (Path(xdg).expanduser() / "opencode").resolve()
    return (Path.home() / ".config" / "opencode").resolve()


def _opencode_plugin_path(base: Path, *, global_mode: bool) -> Path:
    if global_mode:
        return base / "plugins" / "scrub-guard" / "index.ts"
    return base / ".opencode" / "plugins" / "scrub-guard" / "index.ts"


def install_opencode(
    root: Path | None = None,
    settings: dict[str, Any] | None = None,
    *,
    global_mode: bool | None = None,
) -> list[str]:
    is_global = (root is None) if global_mode is None else global_mode
    base = opencode_global_dir() if is_global else Path(root).resolve()
    changed: list[str] = []
    effective = settings or load_settings(None if is_global else base, include_project=not is_global)
    config_path = (
        base / "opencode.jsonc"
        if (base / "opencode.jsonc").is_file() and not (base / "opencode.json").is_file()
        else base / "opencode.json"
    )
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
    changed.append(str(config_path) if is_global else str(config_path.relative_to(base)))

    plugin_file = _opencode_plugin_path(base, global_mode=is_global)
    plugin_file.parent.mkdir(parents=True, exist_ok=True)
    plugin_file.write_text(
        _build_opencode_plugin_ts(None if is_global else base, effective),
        encoding="utf-8",
    )
    changed.append(str(plugin_file) if is_global else str(plugin_file.relative_to(base)))
    return changed


def uninstall_opencode(root: Path | None = None, *, global_mode: bool | None = None) -> list[str]:
    is_global = (root is None) if global_mode is None else global_mode
    base = opencode_global_dir() if is_global else Path(root).resolve()
    removed: list[str] = []
    for name in ("opencode.json", "opencode.jsonc"):
        config_path = base / name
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
                _cleanup_empty_json_or_dir(config_path, base)
                removed.append(str(config_path) if is_global else name)

    plugin_file = _opencode_plugin_path(base, global_mode=is_global)
    if plugin_file.is_file():
        plugin_file.unlink()
        removed.append(str(plugin_file) if is_global else str(plugin_file.relative_to(base)))
        _cleanup_empty_json_or_dir(plugin_file, base)
    return removed


def ensure_global_config(*, secure: bool = False) -> Path:
    """Create or update the global scrub config, preserving user customization."""
    path = global_config_path()
    if not path.is_file():
        base = load_settings(include_project=False)
        if secure:
            base = apply_overrides(base, secure_overrides())
        return write_config(path, base, force=True)
    if secure:
        merged = apply_overrides(load_settings(include_project=False), secure_overrides())
        return write_config(path, merged, force=True)
    return path


def ensure_project_config(root: Path, *, secure: bool = False, force: bool = False) -> Path:
    """Create or update the project config, preserving user customization."""
    path = project_config_path(root)
    if not path.is_file():
        base = load_settings(root, include_project=False)
        if secure:
            base = apply_overrides(base, secure_overrides())
        return write_config(path, base, force=True)
    if secure:
        data = _read_json(path)
        merged = apply_overrides(data, secure_overrides())
        return write_config(path, merged, force=True)
    return path


def run_init(
    root: Path | None = None,
    uninstall: bool = False,
    *,
    settings: dict[str, Any] | None = None,
    global_mode: bool | None = None,
) -> list[str]:
    """Install or uninstall the OpenCode integration (global by default)."""
    is_global = (root is None) if global_mode is None else global_mode
    if uninstall:
        return uninstall_opencode(None if is_global else root, global_mode=is_global)
    effective = settings or load_settings(None if is_global else root, include_project=not is_global)
    return install_opencode(None if is_global else root, effective, global_mode=is_global)
