"""Command-line interface for scrub."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .engine import ScrubConfig, load_allowlist, load_map, restore_text, save_map, scrub_text
from .hooks import run_hook
from .init import SUPPORTED_AGENTS, run_init
from .mcp import serve_stdio

_SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache"})


def _iter_target_files(paths: list[str]) -> tuple[list[Path], list[str]]:
    resolved_files: list[Path] = []
    missing: list[str] = []
    for p_str in paths:
        p = Path(p_str)
        if p.is_file():
            resolved_files.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if any(part in _SKIP_DIRS for part in child.parts):
                    continue
                if child.is_file():
                    resolved_files.append(child)
        else:
            missing.append(p_str)
    return resolved_files, missing


def _read_inputs(paths: list[str]) -> tuple[str, list[str]]:
    if not paths or paths == ["-"]:
        return sys.stdin.read(), []
    files, missing = _iter_target_files(paths)
    if missing:
        return "", missing
    chunks: list[str] = []
    multi = len(files) > 1
    for p in files:
        raw_bytes = p.read_bytes()
        if b"\x00" in raw_bytes[:8192]:
            continue  # Skip binary files during directory scans
        content = raw_bytes.decode("utf-8", errors="replace")
        if multi:
            chunks.append(f"=== {p} ===\n{content}")
        else:
            chunks.append(content)
    return "\n".join(chunks), []


def _run_restore(args: argparse.Namespace) -> int:
    map_path = Path(args.map)
    if not map_path.is_file():
        print(f"scrub error: map file not found: {map_path}", file=sys.stderr)
        return 2
    raw, missing = _read_inputs(args.files)
    if missing:
        print(f"scrub error: file(s) not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    mapping = load_map(map_path)
    sys.stdout.write(restore_text(raw, mapping))
    return 0


def _run_scrub(args: argparse.Namespace) -> int:
    raw, missing = _read_inputs(args.files)
    if missing:
        print(f"scrub error: file(s) not found: {', '.join(missing)}", file=sys.stderr)
        return 2

    existing: dict[str, str] | None = None
    map_path: Path | None = Path(args.map) if args.map else None
    if map_path is not None and map_path.is_file():
        existing = load_map(map_path)

    allow_items = list(load_allowlist(Path(".scrubignore"))) + list(args.allow or [])

    res = scrub_text(
        raw,
        ScrubConfig(
            strict=args.strict,
            entropy=args.entropy,
            existing_map=existing,
            allow=tuple(allow_items),
        ),
    )

    if map_path is not None and res.mapping:
        save_map(map_path, res.mapping)

    if args.format == "json":
        payload = {
            "total_redactions": res.total_redactions,
            "findings": [
                {"category": f.category, "placeholder": f.placeholder, "count": f.count}
                for f in res.findings
            ],
            "text": res.text,
        }
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    elif args.format == "md":
        lines = [
            f"<!-- scrub: {res.total_redactions} redaction(s) -->",
            "```text",
            res.text.rstrip("\n"),
            "```",
        ]
        if res.findings:
            lines.append("")
            lines.append("| Placeholder | Category | Count |")
            lines.append("|---|---|---|")
            for f in res.findings:
                lines.append(f"| `{f.placeholder}` | {f.category} | {f.count} |")
        sys.stdout.write("\n".join(lines) + "\n")
    else:
        sys.stdout.write(res.text)
        if not args.quiet:
            print(
                f"[scrub] {res.total_redactions} redaction(s) across {len(res.findings)} unique secret/PII item(s).",
                file=sys.stderr,
            )

    if args.check and res.total_redactions > 0:
        return 1
    return 0


def _run_init(args: argparse.Namespace, force_uninstall: bool = False) -> int:
    selected: list[str] = []
    if args.all:
        selected = list(SUPPORTED_AGENTS)
    else:
        for agent in SUPPORTED_AGENTS:
            if getattr(args, agent, False):
                selected.append(agent)

    uninstall = force_uninstall or getattr(args, "uninstall", False)
    root = Path(args.path).resolve()
    results = run_init(selected, root=root, uninstall=uninstall)

    verb = "Removed" if uninstall else "Configured"
    any_changed = False
    for agent, files in results.items():
        if files:
            any_changed = True
            print(f"[scrub] {verb} {agent}: {', '.join(files)}")
    if not any_changed:
        print("[scrub] Nothing to remove." if uninstall else "[scrub] No changes made.")
    elif not uninstall and "codex" in results and results["codex"]:
        print("[scrub] Note: run `/hooks` inside Codex CLI once to trust the new project hooks.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scrub",
        description="AI-ready reversible secret & PII sanitizer for logs, configs, and code.",
        epilog=(
            "Subcommands:\n"
            "  scrub init [--opencode|--claude|--cursor|--codex|--all]  Install MCP + automatic guards\n"
            "  scrub uninstall [...]                                    Remove scrub integration cleanly\n"
            "  scrub restore -m MAP [files...]                          Restore placeholders in AI output\n"
            "  scrub mcp                                                Start the built-in MCP stdio server"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-m", "--map", default=None, help="Load/save reversible placeholder map JSON.")
    parser.add_argument("-s", "--strict", action="store_true", help="Also redact loopback/zero IPs.")
    parser.add_argument("-e", "--entropy", action="store_true", help="Also redact high-entropy tokens.")
    parser.add_argument(
        "-a",
        "--allow",
        action="append",
        default=[],
        help="Value or glob pattern to keep unredacted (repeatable; also loads .scrubignore).",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=["text", "json", "md"],
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument("-c", "--check", action="store_true", help="Exit 1 if any secret/PII is found.")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress stderr summary.")
    parser.add_argument("files", nargs="*", help="Files or directories to sanitize (defaults to stdin).")
    return parser


def _build_restore_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scrub restore",
        description="Restore placeholders in AI-generated text using a local map file.",
    )
    parser.add_argument("-m", "--map", required=True, help="Path to local scrub map JSON.")
    parser.add_argument("files", nargs="*", help="Files to restore (defaults to stdin).")
    return parser


def _build_mcp_parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser(
        prog="scrub mcp",
        description="Start the built-in zero-dependency MCP stdio server for OpenCode/Claude/Cursor.",
    )


def _build_init_parser(prog: str = "scrub init", include_uninstall_flag: bool = True) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Install or uninstall scrub MCP + automatic secret guards in AI coding agents.",
    )
    parser.add_argument("--opencode", action="store_true", help="Target OpenCode (opencode.json + V2 plugin).")
    parser.add_argument("--claude", action="store_true", help="Target Claude Code (.mcp.json + .claude/settings.json).")
    parser.add_argument("--cursor", action="store_true", help="Target Cursor (.cursor/mcp.json + .cursor/hooks.json).")
    parser.add_argument("--codex", action="store_true", help="Target Codex CLI (.codex/hooks.json).")
    parser.add_argument("--all", action="store_true", help="Target all supported agents.")
    parser.add_argument("--path", default=".", help="Project root directory (default: current directory).")
    if include_uninstall_flag:
        parser.add_argument("--uninstall", action="store_true", help="Remove scrub configuration from target agents.")
    return parser


def _build_hook_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scrub hook",
        description="Internal hook handler invoked by AI coding agents.",
    )
    parser.add_argument("agent", choices=["claude", "cursor", "codex"], help="Agent format.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)

    if args_list and args_list[0] == "restore":
        args = _build_restore_parser().parse_args(args_list[1:])
        return _run_restore(args)
    if args_list and args_list[0] == "mcp":
        _build_mcp_parser().parse_args(args_list[1:])
        return serve_stdio()
    if args_list and args_list[0] == "init":
        args = _build_init_parser,"scrub init", include_uninstall_flag=True).parse_args(args_list[1:])
        return _run_init(args, force_uninstall=False)
    if args_list and args_list[0] == "uninstall":
        args = _build_init_parser,"scrub uninstall", include_uninstall_flag=False).parse_args(args_list[1:])
        return _run_init(args, force_uninstall=True)
    if args_list and args_list[0] == "hook":
        args = _build_hook_parser,"scrub hook").parse_args(args_list[1:])
        return run_hook(args.agent)

    args = build_parser().parse_args(args_list)
    return _run_scrub(args)


if __name__ == "__main__":
    sys.exit(main())
