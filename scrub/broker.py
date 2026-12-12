"""Local secret broker: decrypts the vault in memory and runs approved profiles.

The broker never exposes a "get secret" operation. It can only:
  * scrub arbitrary text using the vault and the project detection rules,
  * run a profile defined by the user in the global config,
  * list profile names/descriptions,
  * report status and stop.

Profiles are fixed command arrays (never shell strings). Extra arguments are
rejected unless the profile explicitly allows them and they match its pattern.
Child stdout/stderr is redacted before it is returned to the caller.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from multiprocessing.connection import AuthenticationError, Client, Listener
from pathlib import Path
from typing import Any

from .config import build_scrub_config, load_settings, resolve_vault_path
from .engine import scrub_text
from .platform_info import current_user_id, platform_label
from .vault import Vault, VaultError, ensure_outside_workspace

BROKER_AUTHKEY = b"scrub-broker-v1"
_MIN_REDACT_LENGTH = 4
_MAX_SCRUB_BYTES = 2 * 1024 * 1024


class BrokerError(RuntimeError):
    """Raised for broker protocol or configuration errors."""


def _listener_family() -> str:
    return "AF_PIPE" if os.name == "nt" else "AF_UNIX"


def broker_address(root: Path | str) -> str:
    root_path = Path(root).resolve()
    digest = hashlib.sha256(str(root_path).lower().encode("utf-8")).hexdigest()[:16]
    if os.name == "nt":
        return rf"\\.\pipe\scrub-broker-{digest}"
    base = Path.home() / ".scrub"
    base.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(base, 0o700)
    except OSError:
        pass
    return str(base / f"broker-{digest}.sock")


def _expected_broker_user() -> str:
    """Return the broker identity for the current account.

    The broker and the caller must normally run as the same OS user. Keeping
    this check explicit makes an accidental cross-user configuration visible
    in `doctor` and prevents an MCP process from silently using a broker that
    belongs to another account.
    """
    return current_user_id()


def broker_identity() -> dict[str, str]:
    """Return non-secret identity metadata for diagnostics."""
    return {"user_id": current_user_id(), "platform": platform_label()}


def _runtime_env() -> dict[str, str]:
    keys = (
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "TEMP",
        "TMP",
        "COMSPEC",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "TERM",
    )
    return {key: os.environ[key] for key in keys if key in os.environ}


def _variants(value: str) -> set[str]:
    # The exact value is always included, even when it is shorter than four
    # characters. Over-redaction is preferable to leaking a known secret.
    variants = {value}
    variants.add(urllib.parse.quote(value, safe=""))
    variants.add(urllib.parse.quote_plus(value))
    encoded = value.encode("utf-8")
    for fn in (base64.b64encode, base64.urlsafe_b64encode):
        text = fn(encoded).decode("ascii")
        variants.add(text)
        variants.add(text.rstrip("="))
    hexed = encoded.hex()
    variants.add(hexed)
    variants.add(hexed.upper())
    variants.add(json.dumps(value, ensure_ascii=False)[1:-1])
    return {item for item in variants if item}


def _known_secret_pattern(vault: Vault) -> tuple[re.Pattern[str] | None, dict[str, str]]:
    variant_to_placeholder: dict[str, str] = {}
    for index, name in enumerate(vault.names, start=1):
        value = vault.get(name)
        # The model may learn the category and consistency, but never the
        # vault entry name (which can itself disclose provider/account data).
        placeholder = f"<VAULT_SECRET_{index}>"
        for variant in _variants(value):
            variant_to_placeholder.setdefault(variant, placeholder)
    if not variant_to_placeholder:
        return None, {}
    ordered = sorted(variant_to_placeholder, key=len, reverse=True)
    pattern = re.compile("|".join(re.escape(item) for item in ordered))
    return pattern, variant_to_placeholder


def scrub_with_vault(
    text: str,
    vault: Vault,
    settings: dict[str, Any],
    *,
    max_bytes: int = _MAX_SCRUB_BYTES,
) -> dict[str, Any]:
    """Redact exact vault values plus detection rules. Never returns secret values."""
    if len(text.encode("utf-8", errors="replace")) > max_bytes:
        return {"text": "[scrub-broker] input too large", "redactions": 0, "truncated": True}

    # Exact vault values must be removed before generic detection. Otherwise a
    # rule that matches only part of a secret could replace that part and make
    # the remaining fragment impossible to recognize as the full vault value.
    pattern, replacements = _known_secret_pattern(vault)
    exact_count = 0
    if pattern is not None:
        text, exact_count = pattern.subn(lambda match: replacements[match.group(0)], text)
    result = scrub_text(text, build_scrub_config(settings))
    return {
        "text": result.text,
        "redactions": exact_count + result.total_redactions,
        "truncated": False,
    }


def _truncate_output(raw: bytes, limit: int) -> tuple[str, bool]:
    truncated = len(raw) > limit
    data = raw[:limit] if truncated else raw
    return data.decode("utf-8", errors="replace"), truncated


def _profile(settings: dict[str, Any], name: str) -> dict[str, Any]:
    profiles = settings.get("broker", {}).get("profiles", {})
    profile = profiles.get(name)
    if not isinstance(profile, dict):
        raise BrokerError(f"Unknown broker profile: {name}")
    return profile


def _profile_public(name: str, profile: dict[str, Any]) -> dict[str, Any]:
    """Return only non-sensitive profile metadata.

    Secret entry names are intentionally omitted: even names can disclose
    provider/account information to an agent, and the broker has no need to
    expose them to list a profile.
    """
    return {
        "name": name,
        "description": str(profile.get("description", "")),
        "allow_extra_args": bool(profile.get("allow_extra_args", False)),
        "timeout": float(profile.get("timeout", 300)),
    }


def _build_env(profile: dict[str, Any], vault: Vault) -> dict[str, str]:
    # Profiles receive a minimal runtime environment. Ambient environment
    # inheritance is intentionally unsupported because it can leak unrelated
    # credentials into an approved child process.
    if profile.get("inherit_env", False):
        raise BrokerError("inherit_env is not supported; broker profiles use a minimal environment")
    env = _runtime_env()
    for key, value in (profile.get("env") or {}).items():
        env[str(key)] = str(value)
    for name in profile.get("secrets", []):
        env[str(name)] = vault.get(str(name))
    env["SCRUB_BROKER"] = "1"
    return env


def _validate_extra_args(profile: dict[str, Any], args: list[str]) -> None:
    if not args:
        return
    if not profile.get("allow_extra_args", False):
        raise BrokerError("This profile does not accept extra arguments")
    pattern = re.compile(str(profile.get("args_pattern", r"^[A-Za-z0-9._:/=-]+$")))
    for arg in args:
        if not isinstance(arg, str) or len(arg) > 4096 or not pattern.fullmatch(arg):
            raise BrokerError("Invalid argument for this profile")


def run_profile(
    name: str,
    args: list[str],
    vault: Vault,
    settings: dict[str, Any],
    workspace: Path,
) -> dict[str, Any]:
    profile = _profile(settings, name)
    _validate_extra_args(profile, args)
    command = [str(item) for item in profile["command"]] + list(args)
    cwd = Path(str(profile.get("cwd", ".")))
    if not cwd.is_absolute():
        cwd = workspace / cwd
    cwd = cwd.resolve()
    if not cwd.is_dir():
        return {"ok": False, "error": f"Profile cwd does not exist: {cwd}"}
    timeout = float(profile.get("timeout", settings["broker"].get("default_timeout", 300)))
    max_bytes = int(profile.get("max_output_bytes", settings["broker"].get("max_output_bytes", 1048576)))
    max_bytes = max(1024, min(max_bytes, 16 * 1024 * 1024))
    env = _build_env(profile, vault)
    creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    started = time.monotonic()
    try:
        proc = subprocess.run(
            command,
            cwd=str(cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
            shell=False,
            creationflags=creationflags,
        )
        stdout_raw, stderr_raw = proc.stdout or b"", proc.stderr or b""
        exit_code = proc.returncode
        timed_out = False
    except subprocess.TimeoutExpired as exc:
        stdout_raw = exc.stdout or b""
        stderr_raw = exc.stderr or b""
        exit_code = 124
        timed_out = True
    except FileNotFoundError:
        return {"ok": False, "error": f"Command not found for profile {name}"}
    except OSError as exc:
        return {"ok": False, "error": f"Cannot run profile {name}: {exc}"}

    stdout, out_truncated = _truncate_output(stdout_raw, max_bytes)
    stderr, err_truncated = _truncate_output(stderr_raw, max_bytes)
    stdout_scrubbed = scrub_with_vault(stdout, vault, settings, max_bytes=max_bytes)
    stderr_scrubbed = scrub_with_vault(stderr, vault, settings, max_bytes=max_bytes)
    payload = {
        "ok": True,
        "profile": name,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "stdout": stdout_scrubbed["text"],
        "stderr": stderr_scrubbed["text"],
        "redactions": stdout_scrubbed["redactions"] + stderr_scrubbed["redactions"],
        "truncated": out_truncated or err_truncated,
        "duration_ms": round((time.monotonic() - started) * 1000, 1),
    }
    if profile.get("secrets"):
        short = [secret for secret in profile["secrets"] if len(vault.get(secret)) < _MIN_REDACT_LENGTH]
        if short:
            payload["warning"] = "Some secrets are shorter than 4 characters; exact matches are still redacted."
    return payload


def handle_request(
    request: Any,
    vault: Vault,
    settings: dict[str, Any],
    workspace: Path,
    stop_event: threading.Event | None = None,
) -> dict[str, Any]:
    if not isinstance(request, dict):
        return {"ok": False, "error": "Request must be a JSON object"}
    op = str(request.get("op", ""))
    if op == "ping":
        return {
            "ok": True,
            "broker": "scrub",
            "version": 1,
            "user_id": current_user_id(),
            "platform": platform_label(),
            "profiles": sorted(settings.get("broker", {}).get("profiles", {})),
        }
    if op == "profiles":
        return {
            "ok": True,
            "user_id": current_user_id(),
            "platform": platform_label(),
            "profiles": [
                _profile_public(name, profile)
                for name, profile in sorted(settings.get("broker", {}).get("profiles", {}).items())
            ],
        }
    if op == "scrub":
        text = request.get("text")
        if not isinstance(text, str):
            return {"ok": False, "error": "text must be a string"}
        result = scrub_with_vault(text, vault, settings)
        return {"ok": True, **result, "user_id": current_user_id()}
    if op == "run":
        name = request.get("profile")
        args = request.get("args", [])
        if not isinstance(name, str) or not name:
            return {"ok": False, "error": "profile must be a non-empty string"}
        if not isinstance(args, list) or not all(isinstance(item, str) for item in args):
            return {"ok": False, "error": "args must be an array of strings"}
        try:
            result = run_profile(name, args, vault, settings, workspace)
            result["user_id"] = current_user_id()
            return result
        except (BrokerError, VaultError) as exc:
            return {"ok": False, "error": str(exc)}
    if op == "stop":
        if stop_event is not None:
            stop_event.set()
        return {"ok": True, "stopping": True, "user_id": current_user_id()}
    return {"ok": False, "error": f"Unknown broker operation: {op}"}


def _serve_connection(
    conn: Any,
    vault: Vault,
    settings: dict[str, Any],
    workspace: Path,
    stop_event: threading.Event,
    listener: Listener | None = None,
) -> None:
    try:
        request = conn.recv()
        response = handle_request(request, vault, settings, workspace, stop_event)
        conn.send(response)
        if stop_event.is_set() and listener is not None:
            try:
                sock = getattr(getattr(listener, "_listener", None), "_socket", None)
                if sock is not None:
                    sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                listener.close()
            except OSError:
                pass
    except (EOFError, OSError):
        pass
    except Exception as exc:  # never leak a traceback with secrets
        try:
            conn.send({"ok": False, "error": f"Broker error: {type(exc).__name__}"})
        except OSError:
            pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def serve_broker(
    settings: dict[str, Any],
    vault: Vault,
    workspace: Path,
    *,
    address: str | None = None,
    stop_event: threading.Event | None = None,
) -> None:
    """Run the broker until a stop request or Ctrl+C.

    The listener accept call is deliberately isolated in a helper thread. On
    Windows, closing a named-pipe listener does not reliably wake a thread
    blocked in ``accept``; keeping the accept operation separate lets the
    broker thread observe the stop event and exit promptly.
    """
    workspace = workspace.resolve()
    stop = stop_event or threading.Event()
    addr = address or broker_address(workspace)
    if os.name != "nt":
        socket_path = Path(addr)
        if socket_path.exists():
            socket_path.unlink()
    listener = Listener(addr, family=_listener_family(), authkey=BROKER_AUTHKEY)
    if os.name != "nt":
        try:
            os.chmod(addr, 0o600)
        except OSError:
            pass
    print(f"[scrub] broker listening: {addr}", file=sys.stderr)
    profiles = sorted(settings.get("broker", {}).get("profiles", {}))
    print(f"[scrub] profiles: {', '.join(profiles) if profiles else '(none configured)'}", file=sys.stderr)

    def accept_loop() -> None:
        while not stop.is_set():
            try:
                conn = listener.accept()
            except (OSError, EOFError):
                break
            thread = threading.Thread(
                target=_serve_connection,
                args=(conn, vault, settings, workspace, stop, listener),
                daemon=True,
            )
            thread.start()

    accept_thread = threading.Thread(target=accept_loop, daemon=True)
    accept_thread.start()
    try:
        while not stop.wait(0.1):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        try:
            listener.close()
        except OSError:
            pass
        # Do not wait indefinitely on a platform-specific blocked accept.
        accept_thread.join(timeout=1)
        if os.name != "nt":
            Path(addr).unlink(missing_ok=True)
        print("[scrub] broker stopped", file=sys.stderr)


def broker_request(address: str, request: dict[str, Any], *, timeout: float = 30) -> dict[str, Any]:
    try:
        conn = Client(address, family=_listener_family(), authkey=BROKER_AUTHKEY)
    except (FileNotFoundError, ConnectionRefusedError, OSError, AuthenticationError) as exc:
        raise BrokerError(
            "Scrub broker is not running. Start it in a separate terminal with `scrub broker start`."
        ) from exc
    try:
        conn.send(request)
        if not conn.poll(timeout):
            raise BrokerError("Broker request timed out")
        response = conn.recv()
    except (EOFError, OSError) as exc:
        raise BrokerError(f"Broker connection failed: {exc}") from exc
    finally:
        try:
            conn.close()
        except OSError:
            pass
    if not isinstance(response, dict):
        raise BrokerError("Invalid broker response")
    if response.get("user_id") and response["user_id"] != _expected_broker_user():
        raise BrokerError(
            "Scrub broker belongs to a different OS account; refusing to use it. "
            "Start the broker under the same user as OpenCode."
        )
    return response


def run_client(settings: dict[str, Any], workspace: Path, profile: str, args: list[str]) -> int:
    address = broker_address(workspace)
    timeout = float(settings.get("broker", {}).get("default_timeout", 300)) + 60
    try:
        response = broker_request(address, {"op": "run", "profile": profile, "args": args}, timeout=timeout)
    except BrokerError as exc:
        print(f"scrub error: {exc}", file=sys.stderr)
        return 2
    if not response.get("ok"):
        print(f"scrub error: {response.get('error', 'broker error')}", file=sys.stderr)
        return 2
    sys.stdout.write(str(response.get("stdout", "")))
    sys.stderr.write(str(response.get("stderr", "")))
    if response.get("timed_out"):
        print("scrub: profile timed out", file=sys.stderr)
    return int(response.get("exit_code", 0))


def sanitize_client(settings: dict[str, Any], workspace: Path) -> int:
    text = sys.stdin.read()
    try:
        response = broker_request(broker_address(workspace), {"op": "scrub", "text": text}, timeout=30)
    except BrokerError as exc:
        print(f"scrub error: {exc}", file=sys.stderr)
        return 3
    if not response.get("ok"):
        print(f"scrub error: {response.get('error', 'broker error')}", file=sys.stderr)
        return 3
    sys.stdout.write(str(response.get("text", "")))
    return 0


def profiles_client(settings: dict[str, Any], workspace: Path) -> int:
    try:
        response = broker_request(broker_address(workspace), {"op": "profiles"}, timeout=5)
    except BrokerError as exc:
        print(f"scrub error: {exc}", file=sys.stderr)
        return 2
    if not response.get("ok"):
        print(f"scrub error: {response.get('error', 'broker error')}", file=sys.stderr)
        return 2
    profiles = response.get("profiles", [])
    if not isinstance(profiles, list):
        print("scrub error: invalid broker profiles response", file=sys.stderr)
        return 2
    # Print only the public fields. The broker response is not dumped
    # wholesale so future metadata additions cannot accidentally expose
    # secret names or other sensitive profile details to the model.
    public_profiles = [
        {
            "name": str(profile.get("name", "")),
            "description": str(profile.get("description", "")),
        }
        for profile in profiles
        if isinstance(profile, dict)
    ]
    print(json.dumps(public_profiles, indent=2, ensure_ascii=False))
    return 0


def status_client(settings: dict[str, Any], workspace: Path) -> int:
    try:
        response = broker_request(broker_address(workspace), {"op": "ping"}, timeout=5)
    except BrokerError as exc:
        print(f"scrub broker: not running ({exc})", file=sys.stderr)
        return 1
    print(json.dumps(response, indent=2, ensure_ascii=False))
    return 0


def stop_client(settings: dict[str, Any], workspace: Path) -> int:
    try:
        response = broker_request(broker_address(workspace), {"op": "stop"}, timeout=5)
    except BrokerError as exc:
        print(f"scrub error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(response, indent=2, ensure_ascii=False))
    return 0


def workspace_settings(workspace: Path, *, global_only: bool = False) -> dict[str, Any]:
    return load_settings(workspace, include_project=not global_only)


def vault_for_broker(settings: dict[str, Any], workspace: Path, passphrase: str) -> Vault:
    path = resolve_vault_path(settings, workspace)
    ensure_outside_workspace(path, workspace)
    return Vault.load_with_settings(settings, workspace, passphrase)


__all__ = [
    "BROKER_AUTHKEY",
    "BrokerError",
    "broker_address",
    "broker_identity",
    "broker_request",
    "handle_request",
    "profiles_client",
    "run_client",
    "run_profile",
    "sanitize_client",
    "scrub_with_vault",
    "serve_broker",
    "status_client",
    "stop_client",
    "vault_for_broker",
    "workspace_settings",
]
