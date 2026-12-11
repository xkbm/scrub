"""Hook handlers for AI coding agents (Claude Code, Cursor, Codex CLI)."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

from .engine import ScrubConfig, scrub_text

_ALLOWED_ENV_NAMES = frozenset({".env.example", ".env.sample", ".env.template"})

_SENSITIVE_FILE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|/)\.env(?:\.[^/]+)?$", re.IGNORECASE),
    re.compile(r"(?:^|/)\.scrub-map\.json(?:\.bak)?$", re.IGNORECASE),
    re.compile(r"\.(?:pem|key|p12|pfx)$", re.IGNORECASE),
    re.compile(r"(?:^|/)(?:id_rsa|id_ed25519|id_ecdsa)(?:\.pub)?$", re.IGNORECASE),
    re.compile(r"(?:^|/)\.(?:npmrc|pypirc|netrc)$", re.IGNORECASE),
)

_SENSITIVE_CMD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|[\s'\"/\\])\.env(?:\.(?!example\b|sample\b|template\b)[A-Za-z0-9._-]+)?(?=$|[\s'\"])", re.IGNORECASE),
    re.compile(r"(?:^|[\s'\"/\\])\.scrub-map\.json(?:\.bak)?(?=$|[\s'\"])", re.IGNORECASE),
    re.compile(r"[^\s'\"]+\.(?:pem|key|p12|pfx)(?=$|[\s'\"])", re.IGNORECASE),
    re.compile(r"(?:^|[;&|]\s*)(?:printenv|env)(?:\s*$|\s*[|>&;])"),
)


def _normalize_path(raw: str) -> str:
    return raw.replace("\\", "/").strip()


def is_sensitive_path(raw_path: str) -> bool:
    """Return True if path points to a sensitive file or scrub map."""
    norm = _normalize_path(raw_path)
    if not norm:
        return False
    name = Path(norm).name.lower()
    if name in _ALLOWED_ENV_NAMES:
        return False
    return any(p.search(norm) for p in _SENSITIVE_FILE_PATTERNS)


def is_sensitive_command(command: str) -> bool:
    """Return True if a shell command targets sensitive files or dumps raw environment variables."""
    if not command:
        return False
    norm = _normalize_path(command)
    # Allow running scrub itself on sensitive files
    if re.match(r"^\s*(?:python3?\s+-m\s+)?scrub\b", norm):
        return False
    return any(p.search(norm) for p in _SENSITIVE_CMD_PATTERNS)


def _extract_candidate_paths(tool_input: Any) -> list[str]:
    if not isinstance(tool_input, dict):
        return []
    paths: list[str] = []
    for key in ("file_path", "path", "target_file", "filename", "pattern", "glob"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            paths.append(val)
    return paths


def _check_tool_block(tool_name: str, tool_input: Any) -> str | None:
    """Return a human/agent-readable block reason if the tool call accesses sensitive data."""
    if tool_name.startswith("mcp__scrub__") or tool_name.startswith("scrub_"):
        return None

    for path in _extract_candidate_paths(tool_input):
        if is_sensitive_path(path):
            return (
                f"Blocked by scrub: direct access to '{path}' is restricted. "
                "Use the scrub MCP tools (scrub_file / restore_to_file) so secrets never enter the model context."
            )

    if isinstance(tool_input, dict):
        cmd = tool_input.get("command")
        if isinstance(cmd, str) and is_sensitive_command(cmd):
            return (
                "Blocked by scrub: shell command appears to access sensitive files or raw environment secrets. "
                "Use `scrub` or the scrub_file / restore_to_file MCP tools instead."
            )
    return None


def _check_prompt_secrets(prompt: str) -> str | None:
    if not prompt:
        return None
    res = scrub_text(prompt, ScrubConfig(strict=False))
    if res.total_redactions == 0:
        return None
    cats = ", ".join(sorted({f.category for f in res.findings}))
    return (
        f"Blocked by scrub: detected {res.total_redactions} secret/PII item(s) ({cats}) in prompt. "
        "Sanitize with `scrub` before sending."
    )


def handle_claude_hook(payload: dict[str, Any]) -> dict[str, Any] | None:
    event = str(payload.get("hook_event_name") or "")
    if event == "PreToolUse":
        reason = _check_tool_block(str(payload.get("tool_name") or ""), payload.get("tool_input"))
        if reason:
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            }
        return None
    if event == "UserPromptSubmit":
        reason = _check_prompt_secrets(str(payload.get("prompt") or ""))
        if reason:
            return {"decision": "block", "reason": reason}
        return None
    return None


def handle_cursor_hook(payload: dict[str, Any]) -> dict[str, Any] | None:
    event = str(payload.get("hook_event_name") or "")
    if event in ("beforeReadFile", "beforeTabFileRead"):
        file_path = str(payload.get("file_path") or "")
        if is_sensitive_path(file_path):
            return {
                "permission": "deny",
                "user_message": f"Blocked by scrub: '{file_path}' is protected. Use scrub_file MCP instead.",
            }
        return {"permission": "allow"}

    if event == "beforeShellExecution":
        command = str(payload.get("command") or "")
        if is_sensitive_command(command):
            reason = "Blocked by scrub: shell command accesses sensitive files or env secrets. Use scrub_file / restore_to_file."
            return {
                "continue": True,
                "permission": "deny",
                "user_message": reason,
                "agent_message": reason,
            }
        return {"continue": True, "permission": "allow"}

    if event == "preToolUse":
        reason = _check_tool_block(str(payload.get("tool_name") or ""), payload.get("tool_input"))
        if reason:
            return {
                "permission": "deny",
                "user_message": reason,
                "agent_message": reason,
            }
        return {"permission": "allow"}

    if event == "beforeSubmitPrompt":
        reason = _check_prompt_secrets(str(payload.get("prompt") or ""))
        if reason:
            return {"continue": False, "user_message": reason}
        return {"continue": True}

    return None


def handle_codex_hook(payload: dict[str, Any]) -> dict[str, Any] | None:
    event = str(payload.get("hook_event_name") or "")
    if event == "PreToolUse":
        reason = _check_tool_block(str(payload.get("tool_name") or ""), payload.get("tool_input"))
        if reason:
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            }
        return None
    if event == "UserPromptSubmit":
        reason = _check_prompt_secrets(str(payload.get("prompt") or ""))
        if reason:
            return {"decision": "block", "reason": reason}
        return None
    return None


def run_hook(agent: str) -> int:
    """Read hook JSON from stdin and emit agent-compatible decision JSON on stdout."""
    raw = sys.stdin.read().strip()
    if not raw:
        return 0
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return 0
    if not isinstance(payload, dict):
        return 0

    handlers = {
        "claude": handle_claude_hook,
        "cursor": handle_cursor_hook,
        "codex": handle_codex_hook,
    }
    handler = handlers.get(agent)
    if handler is None:
        print(f"scrub error: unknown hook agent '{agent}'", file=sys.stderr)
        return 2

    decision = handler(payload)
    if decision is not None:
        sys.stdout.write(json.dumps(decision, ensure_ascii=False) + "\n")
    return 0
