"""Zero-dependency Model Context Protocol (MCP) stdio server for scrub."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

from .engine import ScrubConfig, load_map, restore_text, save_map, scrub_text

_SERVER_INFO = {
    "name": "scrub",
    "version": "0.1.0",
}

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
]


def _handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "scrub_text":
        map_path_str = args.get("map_path")
        existing: dict[str, str] | None = None
        if map_path_str and Path(map_path_str).is_file():
            existing = load_map(Path(map_path_str))
        allow_list = tuple(str(x) for x in (args.get("allow") or ()))
        res = scrub_text(
            str(args["text"]),
            ScrubConfig(
                strict=bool(args.get("strict", False)),
                entropy=bool(args.get("entropy", False)),
                existing_map=existing,
                allow=allow_list,
            ),
        )
        if map_path_str and res.mapping:
            save_map(Path(map_path_str), res.mapping)
        payload = {
            "sanitized_text": res.text,
            "total_redactions": res.total_redactions,
            "findings": [
                {"category": f.category, "placeholder": f.placeholder, "count": f.count}
                for f in res.findings
            ],
        }
        return {"content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}]}

    if name == "scrub_file":
        file_path = Path(str(args["path"]))
        if not file_path.is_file():
            return {
                "isError": True,
                "content": [{"type": "text", "text": f"File not found: {file_path}"}],
            }
        raw = file_path.read_text(encoding="utf-8", errors="replace")
        return _handle_tool_call(
            "scrub_text",
            {
                "text": raw,
                "strict": args.get("strict", False),
                "entropy": args.get("entropy", False),
                "allow": args.get("allow", []),
                "map_path": args.get("map_path"),
            },
        )

    if name == "restore_text":
        map_path = Path(str(args["map_path"]))
        if not map_path.is_file():
            return {
                "isError": True,
                "content": [{"type": "text", "text": f"Map file not found: {map_path}"}],
            }
        mapping = load_map(map_path)
        restored = restore_text(str(args["text"]), mapping)
        return {"content": [{"type": "text", "text": restored}]}

    if name == "restore_to_file":
        map_path = Path(str(args["map_path"]))
        if not map_path.is_file():
            return {
                "isError": True,
                "content": [{"type": "text", "text": f"Map file not found: {map_path}"}],
            }
        mapping = load_map(map_path)
        raw_text = str(args["text"])
        if raw_text and mapping:
            ordered = sorted(mapping.keys(), key=len, reverse=True)
            pattern = re.compile("|".join(re.escape(k) for k in ordered))
            restored, restored_count = pattern.subn(lambda m: mapping[m.group(0)], raw_text)
        else:
            restored, restored_count = raw_text, 0
        target_path = Path(str(args["target_path"]))
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(restored, encoding="utf-8")
        payload = {
            "status": "written",
            "target_path": str(target_path),
            "placeholders_restored": restored_count,
            "bytes_written": len(restored.encode("utf-8")),
        }
        return {"content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}]}

    return {
        "isError": True,
        "content": [{"type": "text", "text": f"Unknown tool: {name}"}],
    }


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
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": _TOOLS}}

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
