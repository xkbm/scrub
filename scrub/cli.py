"""Command-line interface for scrub."""

from __future__ import annotations

import argparse
import copy
import getpass
import json
import os
import shlex
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .broker import (
    BrokerError,
    broker_address,
    broker_identity,
    broker_request,
    profiles_client,
    run_client,
    sanitize_client,
    serve_broker,
    status_client,
    stop_client,
    vault_for_broker,
)
from .config import (
    ConfigError,
    DEFAULT_CONFIG,
    apply_overrides,
    build_scrub_config,
    global_config_path,
    load_settings,
    project_config_path,
    resolve_vault_path,
    secure_overrides,
    write_config,
)
from .crypto import VaultAuthError
from .engine import load_allowlist, load_map, restore_text, save_map, scrub_text
from .init import ensure_global_config, ensure_project_config, run_init
from .mcp import serve_stdio
from .platform_info import current_user_id
from .vault import Vault, VaultError, ensure_outside_workspace, parse_dotenv, write_example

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
    workspace = Path.cwd().resolve()
    settings = load_settings(workspace)
    security = settings.get("security", {})
    if security.get("sanitizer") == "broker" or not security.get("allow_map", True):
        print(
            "scrub error: restore is disabled in the effective configuration. "
            "Use an approved broker profile instead.",
            file=sys.stderr,
        )
        return 2
    map_path = Path(args.map).expanduser()
    try:
        resolved_map = map_path.resolve()
    except OSError:
        resolved_map = map_path
    if not resolved_map.is_file():
        print(f"scrub error: map file not found: {resolved_map}", file=sys.stderr)
        return 2
    raw, missing = _read_inputs(args.files)
    if missing:
        print(f"scrub error: file(s) not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    mapping = load_map(resolved_map)
    sys.stdout.write(restore_text(raw, mapping))
    return 0


def _run_scrub(args: argparse.Namespace) -> int:
    raw, missing = _read_inputs(args.files)
    if missing:
        print(f"scrub error: file(s) not found: {', '.join(missing)}", file=sys.stderr)
        return 2

    workspace = Path.cwd().resolve()
    settings = load_settings(workspace)
    map_path: Path | None = Path(args.map) if args.map else None
    broker_mode = settings["security"].get("sanitizer") == "broker"

    if broker_mode:
        # In broker mode the CLI must not create a reversible plaintext map.
        # The broker is the only component that knows vault values and it
        # returns sanitized text without a mapping.
        if map_path is not None:
            print(
                "scrub error: --map is disabled in broker mode; use broker profiles instead.",
                file=sys.stderr,
            )
            return 2
        try:
            response = broker_request(
                broker_address(workspace),
                {"op": "scrub", "text": raw},
                timeout=30,
            )
        except BrokerError as exc:
            print(f"scrub error: {exc}", file=sys.stderr)
            return 3
        if not response.get("ok"):
            print(f"scrub error: {response.get('error', 'broker error')}", file=sys.stderr)
            return 3
        sanitized_text = str(response.get("text", ""))
        total_redactions = int(response.get("redactions", 0))
        findings: list[dict[str, object]] = []
    else:
        existing: dict[str, str] | None = None
        if map_path is not None and map_path.is_file():
            existing = load_map(map_path)

        allow_items = (
            list(load_allowlist(Path(".scrubignore")))
            + [str(item) for item in settings["detection"].get("allow", [])]
            + list(args.allow or [])
        )

        res = scrub_text(
            raw,
            build_scrub_config(
                settings,
                strict=args.strict,
                entropy=args.entropy,
                allow=tuple(allow_items),
                existing_map=existing,
            ),
        )
        sanitized_text = res.text
        total_redactions = res.total_redactions
        findings = [
            {"category": f.category, "placeholder": f.placeholder, "count": f.count}
            for f in res.findings
        ]

        if map_path is not None and res.mapping:
            save_map(map_path, res.mapping)

    if args.format == "json":
        payload = {
            "total_redactions": total_redactions,
            "findings": findings,
            "text": sanitized_text,
        }
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    elif args.format == "md":
        lines = [
            f"<!-- scrub: {total_redactions} redaction(s) -->",
            "```text",
            sanitized_text.rstrip("\n"),
            "```",
        ]
        if findings:
            lines.append("")
            lines.append("| Placeholder | Category | Count |")
            lines.append("|---|---|---|")
            for finding in findings:
                lines.append(
                    f"| `{finding['placeholder']}` | {finding['category']} | {finding['count']} |"
                )
        sys.stdout.write("\n".join(lines) + "\n")
    else:
        sys.stdout.write(sanitized_text)
        if not args.quiet:
            print(
                f"[scrub] {total_redactions} redaction(s) across {len(findings)} unique secret/PII item(s).",
                file=sys.stderr,
            )

    if args.check and total_redactions > 0:
        return 1
    return 0


def _passphrase(confirm: bool = False, *, allow_env: bool = False) -> str:
    env = os.environ.get("SCRUB_VAULT_PASSPHRASE")
    if env and allow_env:
        return env
    if not sys.stdin.isatty():
        if env:
            raise VaultError(
                "SCRUB_VAULT_PASSPHRASE is ignored because vault.allow_env_passphrase is false. "
                "Run this command in an interactive terminal."
            )
        raise VaultError("Run this command in an interactive terminal to enter the vault passphrase.")
    value = getpass.getpass("Vault passphrase: ")
    if confirm:
        again = getpass.getpass("Confirm passphrase: ")
        if value != again:
            raise VaultError("Passphrases do not match")
    return value


def _run_config(args: argparse.Namespace) -> int:
    root = Path(getattr(args, "path", ".")).resolve()
    if args.config_action == "init":
        target = global_config_path() if getattr(args, "global_config", False) else project_config_path(root)
        written = write_config(target, force=bool(getattr(args, "force", False)))
        print(f"[scrub] wrote config: {written}")
        return 0
    if args.config_action == "path":
        print(f"global:  {global_config_path()}")
        print(f"project: {project_config_path(root)}")
        settings = load_settings(root)
        print(f"vault:   {resolve_vault_path(settings, root)}")
        return 0
    if args.config_action == "show":
        settings = load_settings(root)
        print(json.dumps(settings, indent=2, ensure_ascii=False))
        return 0
    return 2


def _vault_path(args: argparse.Namespace, root: Path) -> Path:
    settings = load_settings(root, include_project=False)
    return Path(args.path).expanduser().resolve() if getattr(args, "path", None) else resolve_vault_path(settings, root)


def _load_vault_for_args(args: argparse.Namespace, root: Path) -> Vault:
    settings = load_settings(root, include_project=False)
    path = _vault_path(args, root)
    if not getattr(args, "allow_inside", False):
        ensure_outside_workspace(path, root)
    allow_env = bool(settings["vault"].get("allow_env_passphrase", False))
    return Vault.load(
        path,
        _passphrase(allow_env=allow_env),
        scrypt_n=int(settings["vault"]["scrypt_n"]),
        scrypt_r=int(settings["vault"]["scrypt_r"]),
        scrypt_p=int(settings["vault"]["scrypt_p"]),
    )


def _run_vault(args: argparse.Namespace) -> int:
    root = Path(getattr(args, "cwd", ".")).resolve()
    if args.vault_action == "path":
        settings = load_settings(root, include_project=False)
        path = _vault_path(args, root)
        print(path)
        print("outside workspace" if not _is_inside(path, root) else "WARNING: inside workspace")
        return 0

    settings = load_settings(root, include_project=False)
    path = _vault_path(args, root)
    if not getattr(args, "allow_inside", False):
        ensure_outside_workspace(path, root)

    if args.vault_action == "init":
        allow_env = bool(settings["vault"].get("allow_env_passphrase", False))
        vault = Vault.create(
            path,
            _passphrase(confirm=True, allow_env=allow_env),
            force=bool(getattr(args, "force", False)),
            scrypt_n=int(settings["vault"]["scrypt_n"]),
            scrypt_r=int(settings["vault"]["scrypt_r"]),
            scrypt_p=int(settings["vault"]["scrypt_p"]),
        )
        print(f"[scrub] vault created: {vault.path}")
        print("[scrub] Add secrets with `scrub vault set NAME`; never commit the vault file.")
        return 0

    vault = _load_vault_for_args(args, root)
    if args.vault_action == "set":
        name = args.name
        if getattr(args, "stdin", False):
            value = sys.stdin.readline().rstrip("\r\n")
        else:
            if not sys.stdin.isatty():
                raise VaultError("Use --stdin or run interactively to enter a secret value.")
            value = getpass.getpass(f"Value for {name}: ")
        vault.set(name, value)
        print(f"[scrub] stored secret: {name}")
        return 0
    if args.vault_action == "list":
        names = vault.names
        print(f"vault: {vault.path}")
        print(f"secrets: {len(names)}")
        for name in names:
            print(name)
        return 0
    if args.vault_action == "remove":
        removed = vault.remove(args.name)
        print(f"[scrub] removed: {args.name}" if removed else f"[scrub] not found: {args.name}")
        return 0 if removed else 1
    if args.vault_action == "rotate":
        allow_env = bool(settings["vault"].get("allow_env_passphrase", False))
        vault.rotate(_passphrase(confirm=True, allow_env=allow_env))
        print("[scrub] vault passphrase rotated")
        return 0
    if args.vault_action == "import":
        source = Path(args.file)
        example = Path(args.to_example).expanduser().resolve() if args.to_example else None
        imported = vault.import_env(source, to_example=example)
        print(f"[scrub] imported {len(imported)} secret name(s) from {source}")
        if example is not None:
            print(f"[scrub] wrote placeholder example: {example}")
        return 0
    if args.vault_action == "migrate":
        backup = vault.migrate()
        if backup is None:
            print("[scrub] vault already uses AES-256-GCM (v2)")
        else:
            print("[scrub] vault migrated to AES-256-GCM (v2)")
            print(f"[scrub] v1 backup: {backup}")
        return 0
    return 2


def _is_inside(path: Path, root: Path) -> bool:
    try:
        resolved = path.resolve()
        base = root.resolve()
    except OSError:
        return False
    return resolved == base or base in resolved.parents


def _run_broker(args: argparse.Namespace) -> int:
    workspace = Path(getattr(args, "workspace", ".")).resolve()
    if args.broker_action == "start":
        global_settings = load_settings(workspace, include_project=False)
        project_settings = load_settings(workspace, include_project=True)
        settings = copy.deepcopy(project_settings)
        settings["broker"]["profiles"] = copy.deepcopy(global_settings["broker"].get("profiles", {}))
        settings["broker"]["default_timeout"] = global_settings["broker"].get(
            "default_timeout", settings["broker"].get("default_timeout", 300)
        )
        allow_env = bool(global_settings["vault"].get("allow_env_passphrase", False))
        vault = vault_for_broker(global_settings, workspace, _passphrase(allow_env=allow_env))
        serve_broker(settings, vault, workspace)
        return 0
    settings = load_settings(workspace, include_project=True)
    if args.broker_action == "status":
        return status_client(settings, workspace)
    if args.broker_action == "stop":
        return stop_client(settings, workspace)
    if args.broker_action == "profiles":
        return profiles_client(settings, workspace)
    return 2


def _run_run(args: argparse.Namespace) -> int:
    workspace = Path.cwd().resolve()
    settings = load_settings(workspace, include_project=True)
    extra = list(args.args or [])
    if extra and extra[0] == "--":
        extra = extra[1:]
    return run_client(settings, workspace, args.profile, extra)


def _run_sanitize() -> int:
    settings = load_settings(Path.cwd(), include_project=True)
    return sanitize_client(settings, Path.cwd().resolve())


def _doctor_check(
    name: str,
    ok: bool,
    detail: str,
    *,
    warning: bool = False,
) -> dict[str, object]:
    return {"name": name, "ok": ok, "warning": warning, "detail": detail}


def _run_doctor(args: argparse.Namespace) -> int:
    workspace = Path(getattr(args, "path", ".")).resolve()
    settings = load_settings(workspace, include_project=True)
    security = settings["security"]
    vault_path = resolve_vault_path(settings, workspace)
    checks: list[dict[str, object]] = []

    vault_outside = not _is_inside(vault_path, workspace)
    checks.append(
        _doctor_check(
            "vault-outside-workspace",
            vault_outside,
            str(vault_path) if vault_outside else f"Vault is inside workspace: {vault_path}",
        )
    )

    vault_exists = vault_path.is_file()
    vault_encrypted = False
    vault_version = 0
    if vault_exists:
        try:
            envelope = json.loads(vault_path.read_text(encoding="utf-8"))
            if isinstance(envelope, dict):
                vault_version = int(envelope.get("version", 0))
            vault_encrypted = (
                isinstance(envelope, dict)
                and envelope.get("kdf") == "scrypt"
                and "ciphertext" in envelope
                and "secrets" not in envelope
                and (
                    (vault_version == 2 and envelope.get("alg") == "AES-256-GCM")
                    or (vault_version == 1 and "tag" in envelope)
                )
            )
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            vault_encrypted = False
    if not vault_encrypted:
        detail = "Vault is missing or is not a valid encrypted scrub vault."
    elif vault_version == 1:
        detail = "Legacy v1 vault detected; run `scrub vault migrate`."
    else:
        detail = "AES-256-GCM (v2, scrypt) vault detected."
    checks.append(_doctor_check("vault-encrypted", vault_encrypted, detail))

    broker_running = False
    broker_user = ""
    try:
        response = broker_request(
            broker_address(workspace),
            {"op": "ping"},
            timeout=5,
        )
        broker_running = bool(response.get("ok"))
        broker_user = str(response.get("user_id", ""))
    except BrokerError:
        broker_running = False
    checks.append(
        _doctor_check(
            "broker-running",
            broker_running,
            "Broker is running." if broker_running else "Broker is not running.",
        )
    )
    local_user = current_user_id()
    checks.append(
        _doctor_check(
            "broker-identity",
            bool(broker_running and broker_user == local_user),
            f"Agent identity: {local_user}; broker identity: {broker_user or 'unavailable'}.",
            warning=not broker_running,
        )
    )

    secure_posture = (
        security.get("sanitizer") == "broker"
        and security.get("mode") == "strict"
        and security.get("fail_closed") is True
        and security.get("allow_map") is False
        and security.get("allow_restore_text") is False
        and security.get("allow_restore_to_file") is False
    )
    checks.append(
        _doctor_check(
            "secure-posture",
            secure_posture,
            "Broker sanitizer, strict mode, fail-closed, and map/restore operations disabled."
            if secure_posture
            else "Effective configuration is not in the secure broker posture.",
        )
    )

    map_candidates = sorted(workspace.rglob(".scrub-map.json*"))
    checks.append(
        _doctor_check(
            "no-plaintext-map",
            not map_candidates,
            "No plaintext scrub map found in the workspace."
            if not map_candidates
            else "Plaintext scrub map found: "
            + ", ".join(str(path.relative_to(workspace)) for path in map_candidates),
        )
    )

    payload = {
        "ok": all(bool(check["ok"]) for check in checks),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "workspace": str(workspace),
        "vault_path": str(vault_path),
        "identity": broker_identity(),
        "checks": checks,
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0 if payload["ok"] else 1


def _run_init(args: argparse.Namespace, force_uninstall: bool = False) -> int:
    uninstall = force_uninstall or getattr(args, "uninstall", False)
    project_mode = bool(getattr(args, "project", False) or getattr(args, "path", None) is not None)
    root = Path(args.path or ".").resolve() if project_mode else None

    if uninstall:
        files = run_init(root, uninstall=True, global_mode=not project_mode)
        scope = "opencode" if project_mode else "opencode (global)"
        if files:
            print(f"[scrub] Removed {scope}: {', '.join(files)}")
        else:
            print("[scrub] Nothing to remove.")
        print("[scrub] Config and vault were left untouched.")
        return 0

    secure = bool(getattr(args, "secure", False))
    if project_mode:
        assert root is not None
        config_path = ensure_project_config(root, secure=secure)
        settings = load_settings(root)
        files = run_init(root, settings=settings, global_mode=False)
        print(f"[scrub] Configured opencode: {', '.join(files)}")
        if config_path.is_file():
            print(f"[scrub] Config: {config_path.relative_to(root)}")
    else:
        config_path = ensure_global_config(secure=secure)
        settings = load_settings(include_project=False)
        files = run_init(None, settings=settings, global_mode=True)
        print(f"[scrub] Configured opencode (global): {', '.join(files)}")
        if config_path.is_file():
            print(f"[scrub] Config: {config_path}")

    if secure:
        print("[scrub] Secure mode enabled: the guard asks the broker to sanitize outputs.")
        print("[scrub] Next: `scrub vault init`, `scrub vault import .env`, then `scrub broker start`.")
    return 0


def _ask(prompt: str, *, default: bool) -> bool:
    hint = " [Y/n] " if default else " [y/N] "
    answer = input(prompt + hint).strip().lower()
    if not answer:
        return default
    return answer in {"y", "yes", "s", "si", "sí"}


def _save_profile(names: list[str], command: str, *, profile: str = "dev") -> Path:
    """Store an approved broker profile in the global config."""
    path = ensure_global_config()
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw) if raw.strip() else {}
    data.setdefault("broker", {}).setdefault("profiles", {})[profile] = {
        "description": "Run with vault secrets injected",
        "command": shlex.split(command),
        "secrets": names,
    }
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def _run_setup(_args: argparse.Namespace) -> int:
    if not sys.stdin.isatty():
        print("[scrub] setup needs an interactive terminal; run it yourself, not through the agent.", file=sys.stderr)
        return 2

    root = Path.cwd()
    _run_init(argparse.Namespace(path=None, project=False, secure=False, uninstall=False))

    dotenv = root / ".env"
    if not dotenv.is_file():
        print("\n[scrub] No .env here. Protected files are blocked for the agent.")
        print("[scrub] Restart OpenCode. Nothing else to configure.")
        return 0

    print(f"\n[scrub] Found {dotenv}")
    if not _ask("Move its secrets into the encrypted vault?", default=True):
        print("[scrub] Kept as is. Direct reads are blocked, but a shell can still reach it.")
        return 0

    settings = load_settings(None, include_project=False)
    vault_path = resolve_vault_path(settings, root)
    ensure_outside_workspace(vault_path, root)
    crypto = {key: int(settings["vault"][key]) for key in ("scrypt_n", "scrypt_r", "scrypt_p")}
    allow_env = bool(settings["vault"].get("allow_env_passphrase", False))
    if vault_path.is_file():
        vault = Vault.load(vault_path, _passphrase(allow_env=allow_env), **crypto)
    else:
        vault = Vault.create(vault_path, _passphrase(confirm=True, allow_env=allow_env), **crypto)

    example = root / ".env.example"
    names = vault.import_env(dotenv, to_example=None if example.exists() else example)
    print(f"[scrub] Imported {len(names)} secret(s) into {vault_path}")
    if example.is_file():
        print(f"[scrub] Placeholder example: {example}")

    command = input("\nCommand that needs these secrets (Enter to skip): ").strip()
    if command:
        _save_profile(names, command)
        print("[scrub] Profile 'dev' saved. Start the broker with: scrub broker start")

    if _ask(f"Delete the plaintext {dotenv.name} now?", default=False):
        dotenv.unlink()
        print("[scrub] Deleted. Make sure you have a backup if you still need it.")

    print("\n[scrub] Done. Restart OpenCode so it reloads the config.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scrub",
        description="AI-ready reversible secret & PII sanitizer for logs, configs, and code.",
        epilog=(
            "Subcommands:\n"
            "  scrub setup                             Interactive setup: guard, vault, profile\n"
            "  scrub init [--secure] [--path DIR]      Install the MCP server + OpenCode guard\n"
            "  scrub uninstall [--opencode]            Remove the OpenCode integration cleanly\n"
            "  scrub config init|show|path             Manage user/project customization\n"
            "  scrub vault init|set|list|remove|...    Manage the encrypted secret vault\n"
            "  scrub broker start|status|stop|profiles Start or inspect the secret broker\n"
            "  scrub run PROFILE [args...]             Run an approved broker profile\n"
            "  scrub sanitize                          Sanitize stdin through the broker\n"
            "  scrub doctor                            Check vault, broker, identity, and secure posture\n"
            "  scrub restore -m MAP [files...]         Restore placeholders in AI output\n"
            "  scrub mcp                               Start the built-in MCP stdio server"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-m", "--map", default=None, help="Load/save reversible placeholder map JSON.")
    parser.add_argument("-s", "--strict", action="store_true", default=None, help="Also redact loopback/zero IPs.")
    parser.add_argument("-e", "--entropy", action="store_true", default=None, help="Also redact high-entropy tokens.")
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
        description="Start the built-in zero-dependency MCP stdio server.",
    )


def _build_init_parser(prog: str = "scrub init", include_uninstall_flag: bool = True) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Install or uninstall the scrub MCP server and guard for OpenCode (global by default).",
    )
    parser.add_argument(
        "--opencode",
        action="store_true",
        help="Target OpenCode (default; kept for compatibility).",
    )
    parser.add_argument(
        "--project",
        action="store_true",
        help="Install or uninstall only in the current project instead of global OpenCode config.",
    )
    parser.add_argument(
        "--secure",
        action="store_true",
        help="Enable broker-backed sanitization, no plaintext map, and restore_to_file disabled.",
    )
    parser.add_argument("--path", default=None, help="Install or uninstall in a specific project directory.")
    if include_uninstall_flag:
        parser.add_argument("--uninstall", action="store_true", help="Remove the OpenCode integration.")
    return parser


def _build_config_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="scrub config", description="Manage scrub customization.")
    sub = parser.add_subparsers(dest="config_action", required=True)
    init = sub.add_parser("init", help="Write a complete default config file.")
    init.add_argument("--path", default=".", help="Project root (default: current directory).")
    init.add_argument("--global", dest="global_config", action="store_true", help="Write the global config.")
    init.add_argument("--force", action="store_true", help="Overwrite an existing config.")
    init.set_defaults(func=_run_config)
    show = sub.add_parser("show", help="Print the effective merged config.")
    show.add_argument("--path", default=".", help="Project root (default: current directory).")
    show.set_defaults(func=_run_config)
    path = sub.add_parser("path", help="Print config and vault paths.")
    path.add_argument("--path", default=".", help="Project root (default: current directory).")
    path.set_defaults(func=_run_config)
    return parser


def _build_vault_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="scrub vault", description="Manage the encrypted secret vault.")
    sub = parser.add_subparsers(dest="vault_action", required=True)
    init = sub.add_parser("init", help="Create an encrypted vault.")
    init.add_argument("--path", default=None, help="Vault file path (default: global config/data dir).")
    init.add_argument("--force", action="store_true", help="Overwrite an existing vault.")
    init.add_argument("--allow-inside", action="store_true", help="Allow the vault inside the project.")
    init.set_defaults(func=_run_vault)
    set_cmd = sub.add_parser("set", help="Store a secret value (hidden prompt).")
    set_cmd.add_argument("name")
    set_cmd.add_argument("--stdin", action="store_true", help="Read the value from stdin.")
    set_cmd.add_argument("--path", default=None)
    set_cmd.add_argument("--allow-inside", action="store_true")
    set_cmd.set_defaults(func=_run_vault)
    list_cmd = sub.add_parser("list", help="List secret names only.")
    list_cmd.add_argument("--path", default=None)
    list_cmd.add_argument("--allow-inside", action="store_true")
    list_cmd.set_defaults(func=_run_vault)
    remove = sub.add_parser("remove", help="Remove a secret by name.")
    remove.add_argument("name")
    remove.add_argument("--path", default=None)
    remove.add_argument("--allow-inside", action="store_true")
    remove.set_defaults(func=_run_vault)
    rotate = sub.add_parser("rotate", help="Re-encrypt the vault with a new passphrase.")
    rotate.add_argument("--path", default=None)
    rotate.add_argument("--allow-inside", action="store_true")
    rotate.set_defaults(func=_run_vault)
    import_cmd = sub.add_parser("import", help="Import KEY=VALUE pairs from a dotenv file.")
    import_cmd.add_argument("file")
    import_cmd.add_argument("--to-example", default=None, help="Write a placeholder .env.example.")
    import_cmd.add_argument("--path", default=None)
    import_cmd.add_argument("--allow-inside", action="store_true")
    import_cmd.set_defaults(func=_run_vault)
    migrate = sub.add_parser("migrate", help="Re-encrypt a legacy v1 vault with AES-256-GCM.")
    migrate.add_argument("--path", default=None)
    migrate.add_argument("--allow-inside", action="store_true")
    migrate.set_defaults(func=_run_vault)
    path = sub.add_parser("path", help="Print the vault path.")
    path.add_argument("--path", default=None)
    path.set_defaults(func=_run_vault)
    return parser


def _build_broker_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="scrub broker", description="Run or inspect the local secret broker.")
    sub = parser.add_subparsers(dest="broker_action", required=True)
    start = sub.add_parser("start", help="Start the broker in the foreground.")
    start.add_argument("--workspace", default=".", help="Project root (default: current directory).")
    start.set_defaults(func=_run_broker)
    for action, text in (
        ("status", "Report whether the broker is running."),
        ("stop", "Ask the running broker to stop."),
        ("profiles", "List approved broker profiles."),
    ):
        cmd = sub.add_parser(action, help=text)
        cmd.add_argument("--workspace", default=".")
        cmd.set_defaults(func=_run_broker)
    return parser


def _build_run_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="scrub run", description="Run an approved broker profile.")
    parser.add_argument("profile")
    parser.add_argument("args", nargs=argparse.REMAINDER)
    parser.set_defaults(func=_run_run)
    return parser


def _build_sanitize_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scrub sanitize",
        description="Sanitize stdin through the broker. Fails closed if the broker is unavailable.",
    )
    parser.set_defaults(func=lambda _args: _run_sanitize())
    return parser


def _build_setup_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scrub setup",
        description="Interactive setup: guard, encrypted vault, and an optional run profile.",
    )
    parser.set_defaults(func=_run_setup)
    return parser


def _build_doctor_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scrub doctor",
        description="Check the encrypted vault, broker, identity, and secure posture.",
    )
    parser.add_argument("--path", default=".", help="Project root to inspect (default: current directory).")
    parser.set_defaults(func=_run_doctor)
    return parser


def _main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)

    if args_list and args_list[0] in {"config", "vault", "broker", "run", "sanitize", "doctor", "setup"}:
        sub = args_list[0]
        parsers = {
            "config": _build_config_parser,
            "vault": _build_vault_parser,
            "broker": _build_broker_parser,
            "run": _build_run_parser,
            "sanitize": _build_sanitize_parser,
            "doctor": _build_doctor_parser,
            "setup": _build_setup_parser,
        }
        args = parsers[sub]().parse_args(args_list[1:])
        return int(args.func(args))
    if args_list and args_list[0] == "restore":
        args = _build_restore_parser().parse_args(args_list[1:])
        return _run_restore(args)
    if args_list and args_list[0] == "mcp":
        _build_mcp_parser().parse_args(args_list[1:])
        return serve_stdio()
    if args_list and args_list[0] == "init":
        args = _build_init_parser("scrub init", include_uninstall_flag=True).parse_args(args_list[1:])
        return _run_init(args, force_uninstall=False)
    if args_list and args_list[0] == "uninstall":
        args = _build_init_parser("scrub uninstall", include_uninstall_flag=False).parse_args(args_list[1:])
        return _run_init(args, force_uninstall=True)

    args = build_parser().parse_args(args_list)
    return _run_scrub(args)


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except (ConfigError, VaultError, VaultAuthError) as exc:
        print(f"scrub error: {exc}", file=sys.stderr)
        return 2
    except BrokerError as exc:
        print(f"scrub error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
