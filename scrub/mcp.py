"""Zero-dependency Model Context Protocol (MCP) stdio server for scrub."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .broker import BrokerError, broker_address, broker_request
from .config import ConfigError, build_scrub_config, load_settings
from .engine import load_map, restore_text, save_map, scrub_text

_SERVER_INFO = {
    "name": "scrub",
    "version": __version__,
}

# Name reserved for reversible maps: the OpenCode guard blocks reads of it.
_MAP_NAME = ".scrub-map.json"

_TOOLS = [
    {
        "name": "scrub_text",
        "description": (
            "Sanitize secrets, API keys, tokens, DB URLs, emails, IPs, and user home paths "
            "from text using deterministic, reversible placeholders."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Raw text, log, or config to sanitize."},
                "strict": {"type": "boolean", "default": False},
                "entropy": {"type": "boolean", "default": False},
                "allow": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of exact values or glob patterns to keep unredacted.",
                },
                "map_path": {
                    "type": "string",
                    "description": "Optional local path to load/save reversible placeholder map.",
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "scrub_file",
        "description": "Read a local file and return its sanitized contents without modifying the original.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to local file to sanitize."},
                "strict": {"type": "boolean", "default": False},
                "entropy": {"type": "boolean", "default": False},
                "allow": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of exact values or glob patterns to keep unredacted.",
                },
                "map_path": {
                    "type": "string",
                    "description": "Optional local path to load/save reversible placeholder map.",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "restore_text",
        "description": "Restore redacted placeholders in AI-generated output using a local scrub map file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Text containing placeholders like <IP_1>."},
                "map_path": {"type": "string", "description": "Path to local scrub map JSON file."},
            },
            "required": ["text", "map_path"],
        },
    },
    {
        "name": "restore_to_file",
        "description": (
            "Restore redacted placeholders using a local scrub map file and write the result "
            "directly to a local file without returning secret values to the model context."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Sanitized text containing placeholders like <API_KEY_1>.",
                },
                "target_path": {
                    "type": "string",
                    "description": "Local file path where the restored content will be written.",
                },
                "map_path": {"type": "string", "description": "Path to local scrub map JSON file."},
            },
            "required": ["text", "target_path", "map_path"],
        },
    },
    {
        "name": "scrub_profiles",
        "description": "List approved broker profiles (names and descriptions only; never secret values).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "scrub_run",
        "description": (
            "Run an approved broker profile. Secrets are injected into the child process and "
            "stdout/stderr are redacted before they reach the model."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": {"type": "string", "description": "Approved broker profile name."},
                "args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional arguments; the profile decides whether they are allowed.",
                },
            },
            "required": ["profile"],
        },
    },
]


def _settings() -> dict[str, Any]:
    settings = load_settings(_workspace_root(), include_project=True)
    security = settings.get("security", {})
    if security.get("sanitizer") == "broker":
        # Broker mode never permits plaintext restoration, regardless of
        # project-level or environment-level overrides.
        security["allow_map"] = False
        security["allow_restore_text"] = False
        security["allow_restore_to_file"] = False
    return settings


def _restore_text_allowed(settings: dict[str, Any]) -> bool:
    """Return whether the trusted effective policy enables plaintext restore."""
    security = settings.get("security", {})
    if security.get("sanitizer") == "broker":
        return False
    return bool(security.get("allow_restore_text", False))



def _workspace_root() -> Path:
    raw = os.environ.get("SCRUB_WORKSPACE")
    if raw and raw.strip():
        return Path(raw).expanduser().resolve()
    return Path.cwd().resolve()


def _resolve_in_workspace(raw: str, label: str) -> Path:
    root = _workspace_root()
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        resolved = candidate.resolve()
    except OSError as exc:
        raise ValueError(f"Invalid {label}: {raw}") from exc
    if resolved != root and root not in resolved.parents:
        raise ValueError(f"{label} must be inside the workspace: {root}")
    return resolved


def _optional_workspace_path(args: dict[str, Any], key: str) -> Path | None:
    raw = args.get(key)
    if raw is None or not str(raw).strip():
        return None
    return _resolve_in_workspace(str(raw), key)


def _required_workspace_path(args: dict[str, Any], key: str) -> Path:
    path = _optional_workspace_path(args, key)
    if path is None:
        raise ValueError(f"{key} is required")
    return path


def _map_path(args: dict[str, Any], *, required: bool = False) -> Path | None:
    """Resolve a map path and force the guard-protected default name.

    An agent that may pick the map filename could otherwise write a map to a
    path the guard does not block, then read it back to recover the values.
    """
    path = _required_workspace_path(args, "map_path") if required else _optional_workspace_path(args, "map_path")
    if path is None:
        return None
    if path.name != _MAP_NAME:
        raise ValueError(f"map_path must be named {_MAP_NAME} so the agent guard can block reads")
    return path


def _error(message: str) -> dict[str, Any]:
    return {"isError": True, "content": [{"type": "text", "text": message}]}


def _broker_scrub(text: str) -> dict[str, Any] | None:
    """Redact through the broker, which knows the real vault values."""
    try:
        response = broker_request(
            broker_address(_workspace_root()), {"op": "scrub", "text": text}, timeout=15
        )
    except BrokerError:
        return None
    if not response.get("ok"):
        return None
    return {"text": str(response.get("text", "")), "redactions": int(response.get("redactions", 0))}


def _tools() -> list[dict[str, Any]]:
    try:
        settings = _settings()
        security = settings["security"]
    except (ConfigError, OSError, ValueError):
        settings = {
            "security": {
                "allow_map": False,
                "allow_restore_text": False,
                "allow_restore_to_file": False,
            }
        }
        security = settings["security"]
    hidden: set[str] = set()
    allow_map = bool(security.get("allow_map", True))
    if not allow_map or not _restore_text_allowed(settings):
        hidden.add("restore_text")
    if not allow_map or not security.get("allow_restore_to_file", True):
        hidden.add("restore_to_file")
    return [tool for tool in _TOOLS if tool["name"] not in hidden]



def _handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    try:
        settings = _settings()
    except (ConfigError, OSError, ValueError) as exc:
        return _error(f"Invalid scrub configuration: {exc}")
    security = settings["security"]
    allow_map = bool(security.get("allow_map", True))
    allow_restore_text = _restore_text_allowed(settings)
    broker_mode = security.get("sanitizer") == "broker"
    if broker_mode:
        allow_map = False
        allow_restore_text = False




    if name == "scrub_text":
        if args.get("map_path") and not allow_map:
            return _error(
                "map_path is disabled in this project (security.allow_map = false). "
                "Secrets stay in the encrypted vault and are restored only through broker profiles."
            )
        if args.get("map_path") and broker_mode:
            return _error(
                "map_path is disabled in broker mode. "
                "Secrets stay in the encrypted vault and are restored only through broker profiles."
            )
        try:
            map_path = _map_path(args)
        except ValueError as exc:
            return _error(str(exc))
        existing: dict[str, str] | None = None
        if map_path is not None and map_path.is_file():
            existing = load_map(map_path)
        allow_list = tuple(str(x) for x in (args.get("allow") or ()))
        strict = args.get("strict") if "strict" in args else None
        entropy = args.get("entropy") if "entropy" in args else None
        raw_text = str(args["text"])

        strict_mode = security.get("mode") == "strict"
        broker_result = _broker_scrub(raw_text) if broker_mode else None

        if broker_result is not None:
            # The broker removes exact vault values before generic rules and
            # never returns a reversible mapping.
            sanitized_text = broker_result["text"]
            total = broker_result["redactions"]
            findings = []
        elif broker_mode:
            return _error(
                "The scrub broker is not running, so this output cannot be sanitized safely. "
                "Start it with `scrub broker start` in a separate terminal. Nothing was returned."
            )
        else:
            res = scrub_text(
                raw_text,
                build_scrub_config(
                    settings,
                    strict=bool(strict) if strict is not None else None,
                    entropy=bool(entropy) if entropy is not None else None,
                    existing_map=existing,
                    allow=allow_list,
                ),
            )
            sanitized_text = res.text
            total = res.total_redactions
            findings = [
                {"category": f.category, "placeholder": f.placeholder, "count": f.count}
                for f in res.findings
            ]
            if map_path is not None and res.mapping:
                save_map(map_path, res.mapping)
        payload = {
            "sanitized_text": sanitized_text,
            "total_redactions": total,
            "findings": findings,
        }
        return {"content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}]}

    if name == "scrub_file":
        raw_path = str(args["path"])
        if security.get("workspace_only", True):
            try:
                file_path = _resolve_in_workspace(raw_path, "path")
            except ValueError as exc:
                return _error(str(exc))
        else:
            file_path = Path(raw_path)
        if not file_path.is_file():
            return _error(f"File not found: {file_path}")
        raw = file_path.read_text(encoding="utf-8", errors="replace")
        try:
            map_path = _map_path(args)
        except ValueError as exc:
            return _error(str(exc))
        forwarded: dict[str, Any] = {
            "text": raw,
            "allow": args.get("allow", []),
            "map_path": str(map_path) if map_path is not None else None,
        }
        if "strict" in args:
            forwarded["strict"] = args["strict"]
        if "entropy" in args:
            forwarded["entropy"] = args["entropy"]
        return _handle_tool_call("scrub_text", forwarded)

    if name == "restore_text":
        if not allow_restore_text:
            return _error(
                "restore_text is disabled by default because it returns secret values to the model. "
                "Enable security.allow_restore_text in the global scrub configuration only if this is intentional."
            )
        if not allow_map:
            return _error("Map-based restoration is disabled in this project (security.allow_map = false).")
        try:
            map_path = _map_path(args, required=True)
        except ValueError as exc:
            return _error(str(exc))
        if not map_path.is_file():
            return _error(f"Map file not found: {map_path}")
        mapping = load_map(map_path)
        restored = restore_text(str(args["text"]), mapping)
        return {"content": [{"type": "text", "text": restored}]}

    if name == "restore_to_file":
        if security.get("sanitizer") == "broker" or not security.get("allow_restore_to_file", True):
            return _error(
                "restore_to_file is disabled in this project (security.allow_restore_to_file = false). "
                "Restored secrets would land in the workspace, so use a broker profile instead."
            )
        if not allow_map:
            return _error("Map-based restoration is disabled in this project (security.allow_map = false).")
        try:
            map_path = _map_path(args, required=True)
            target_path = _required_workspace_path(args, "target_path")
        except ValueError as exc:
            return _error(str(exc))
        if not map_path.is_file():
            return _error(f"Map file not found: {map_path}")
        mapping = load_map(map_path)
        raw_text = str(args["text"])
        if raw_text and mapping:
            ordered = sorted(mapping.keys(), key=len, reverse=True)
            pattern = re.compile("|".join(re.escape(k) for k in ordered))
            restored, restored_count = pattern.subn(lambda m: mapping[m.group(0)], raw_text)
        else:
            restored, restored_count = raw_text, 0
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(restored, encoding="utf-8")
        payload = {
            "status": "written",
            "target_path": str(target_path),
            "placeholders_restored": restored_count,
            "bytes_written": len(restored.encode("utf-8")),
        }
        return {"content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}]}

    if name == "scrub_profiles":
        try:
            response = broker_request(
                broker_address(_workspace_root()), {"op": "profiles"}, timeout=5
            )
        except BrokerError as exc:
            return _error(str(exc))
        if not response.get("ok"):
            return _error(str(response.get("error", "broker error")))
        profiles = response.get("profiles", [])
        if not isinstance(profiles, list):
            return _error("Invalid broker profiles response")
        payload = {
            "profiles": [
                {
                    "name": str(profile.get("name", "")),
                    "description": str(profile.get("description", "")),
                }
                for profile in profiles
                if isinstance(profile, dict)
            ],
            "broker_running": True,
            "user_id": response.get("user_id"),
        }
        return {"content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}]}

    if name == "scrub_run":
        profile = str(args.get("profile", "")).strip()
        if not profile:
            return _error("profile is required")
        extra = args.get("args", [])
        if not isinstance(extra, list) or not all(isinstance(item, str) for item in extra):
            return _error("args must be an array of strings")
        try:
            response = broker_request(
                broker_address(_workspace_root()),
                {"op": "run", "profile": profile, "args": extra},
                timeout=float(settings.get("broker", {}).get("default_timeout", 300)) + 60,
            )
        except BrokerError as exc:
            return _error(str(exc))
        if not response.get("ok"):
            return _error(str(response.get("error", "broker error")))
        payload = {
            "profile": profile,
            "exit_code": response.get("exit_code"),
            "stdout": response.get("stdout", ""),
            "stderr": response.get("stderr", ""),
            "redactions": response.get("redactions", 0),
            "duration_ms": response.get("duration_ms"),
        }
        if response.get("warning"):
            payload["warning"] = response["warning"]
        return {"content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}]}

    return _error(f"Unknown tool: {name}")


def handle_rpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP message and return a response (or None for notifications)."""
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "initialize":
        result = {
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": _SERVER_INFO,
        }
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    if method == "notifications/initialized":
        return None

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": _tools()}}

    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        tool_res = _handle_tool_call(tool_name, arguments)
        return {"jsonrpc": "2.0", "id": msg_id, "result": tool_res}

    if msg_id is None:
        return None

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(stdin: Any = None, stdout: Any = None) -> int:
    """Run the MCP JSON-RPC server over stdio line-delimited JSON."""
    inp = stdin or sys.stdin
    out = stdout or sys.stdout
    for raw_line in inp:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            out.write(json.dumps(err_resp) + "\n")
            out.flush()
            continue
        resp = handle_rpc_message(msg)
        if resp is not None:
            out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out.flush()
    return 0
