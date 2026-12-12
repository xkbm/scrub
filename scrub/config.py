"""User-configurable settings for scrub (global, project, and environment)."""

from __future__ import annotations

import copy
import json
import os
import re
from pathlib import Path
from typing import Any

from .engine import ScrubConfig

DEFAULT_PLACEHOLDER_FORMAT = "<{category}_{index}>"

DEFAULT_CONFIG: dict[str, Any] = {
    "version": 1,
    "detection": {
        "strict": False,
        "entropy": False,
        "entropy_threshold": 4.3,
        "allow": [],
        "rules": [],
        "placeholder_format": DEFAULT_PLACEHOLDER_FORMAT,
        "placeholder_mode": "indexed",
        "opaque_placeholder_format": "<{category}_REDACTED_{token}>",
    },
    "security": {
        "mode": "balanced",
        "sanitizer": "local",
        "fail_closed": True,
        "workspace_only": True,
        "scrub_tool_outputs": True,
        "allow_map": True,
        "allow_restore_text": False,
        # Off by default: an agent could otherwise write plaintext to disk and
        # read it back, bypassing the file guard.
        "allow_restore_to_file": False,
        "blocked_paths": [
            "**/.env",
            "**/.env.*",
            "**/.scrub-map.json",
            "**/.scrub-map.json.bak",
            "**/*.pem",
            "**/*.key",
            "**/*.p12",
            "**/*.pfx",
            "**/.npmrc",
            "**/.pypirc",
            "**/.netrc",
            "**/.scrubconfig.json",
            "**/.opencode/plugins/scrub-guard/**",
            "**/vault.json",
            "**/vault.bin",
        ],
        "allowed_paths": [
            "**/.env.example",
            "**/.env.sample",
            "**/.env.template",
        ],
        "blocked_commands": [
            r"(?:^|[\s'\"/\\])\.env(?:\.(?!example\b|sample\b|template\b)[A-Za-z0-9._-]+)?(?=$|[\s'\"])",
            r"(?:^|[\s'\"/\\])\.scrub-map\.json(?:\.bak)?(?=$|[\s'\"])",
            r"[^\s'\"]+\.(?:pem|key|p12|pfx)(?=$|[\s'\"])",
            r"(?:^|[;&|]\s*)(?:printenv|env|set)(?:\s*$|\s*[|>&;])",
            r"\b(?:python(?:3(?:\.\d+)?)?\s+-m\s+)?scrub(?:\.cli)?(?:\.exe)?\s+(?:vault|broker|config|init|uninstall|restore)\b",
            r"\b(?:get-childitem|gci|dir|ls)\s+env:",
            r"\b(?:cat|type|more|get-content|gc)\b[^\n]*(?:\.env|\.scrub-map|vault\.json|\.pem|\.key|\.scrubconfig\.json)\b",
            # Any scrub map holds the original values in clear text, whatever its name.
            r"\b(?:cat|type|more|get-content|gc)\b[^\n]*map[^\n]*\.json\b",
            r"\bSCRUB_VAULT(?:_PASSPHRASE)?\b",
            r"\$env:[A-Za-z_][A-Za-z0-9_]*",
            r"\bnet\s+user\b",
            r"\bwhoami\s*/user\b",
        ],
        "protected_paths": [
            "**/.scrubconfig.json",
            "**/.opencode/**",
            "**/opencode.json",
            "**/opencode.jsonc",
        ],
    },
    "vault": {
        "path": "",
        "scrypt_n": 32768,
        "scrypt_r": 8,
        "scrypt_p": 1,
        "allow_env_passphrase": False,
    },
    "broker": {
        "max_output_bytes": 1048576,
        "default_timeout": 300,
        "profiles": {},
    },
}


class ConfigError(ValueError):
    """Raised when a configuration file is invalid."""


def _platform_config_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("APPDATA")
        if base:
            return Path(base)
        return Path.home() / "AppData" / "Roaming"
    base = os.environ.get("XDG_CONFIG_HOME")
    if base:
        return Path(base)
    return Path.home() / ".config"


def _platform_data_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base)
        return Path.home() / "AppData" / "Local"
    base = os.environ.get("XDG_DATA_HOME")
    if base:
        return Path(base)
    return Path.home() / ".local" / "share"


def global_config_path() -> Path:
    override = os.environ.get("SCRUB_CONFIG")
    if override and override.strip():
        return Path(override).expanduser().resolve()
    return _platform_config_dir() / "scrub" / "config.json"


def default_vault_path() -> Path:
    override = os.environ.get("SCRUB_VAULT")
    if override and override.strip():
        return Path(override).expanduser().resolve()
    return _platform_data_dir() / "scrub" / "vault.json"


def project_config_path(root: Path | str) -> Path:
    override = os.environ.get("SCRUB_PROJECT_CONFIG")
    if override and override.strip():
        return Path(override).expanduser().resolve()
    return Path(root).resolve() / ".scrubconfig.json"


def _read_json(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Cannot read config {path}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"Expected a JSON object in {path}")
    return data


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_merge(base[key], value)
        else:
            base[key] = copy.deepcopy(value)
    return base


def _validate_placeholder_format(fmt: str) -> None:
    if "{category}" not in fmt or "{index}" not in fmt:
        raise ConfigError("detection.placeholder_format must contain {category} and {index}")
    try:
        sample = fmt.format(category="TEST", index=1)
    except (KeyError, IndexError, ValueError) as exc:
        raise ConfigError(f"Invalid detection.placeholder_format: {exc}") from exc
    if not sample:
        raise ConfigError("detection.placeholder_format produced an empty placeholder")


def _validate_opaque_placeholder_format(fmt: str) -> None:
    if "{category}" not in fmt or "{token}" not in fmt:
        raise ConfigError(
            "detection.opaque_placeholder_format must contain {category} and {token}"
        )
    try:
        sample = fmt.format(category="TEST", token="0123456789abcdef01234567")
    except (KeyError, IndexError, ValueError) as exc:
        raise ConfigError(f"Invalid detection.opaque_placeholder_format: {exc}") from exc
    if not sample:
        raise ConfigError("detection.opaque_placeholder_format produced an empty placeholder")


def _compile_rule(rule: object, index: int) -> None:
    if not isinstance(rule, dict):
        raise ConfigError(f"detection.rules[{index}] must be an object")
    name = rule.get("name")
    pattern = rule.get("pattern")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
        raise ConfigError(f"detection.rules[{index}].name must match [A-Z][A-Z0-9_]*")
    if not isinstance(pattern, str) or not pattern:
        raise ConfigError(f"detection.rules[{index}].pattern must be a non-empty string")
    group = rule.get("group", 0)
    if not isinstance(group, int) or group < 0:
        raise ConfigError(f"detection.rules[{index}].group must be a non-negative integer")
    flags = rule.get("flags", "")
    if not isinstance(flags, str) or any(ch not in "imsx" for ch in flags):
        raise ConfigError(f"detection.rules[{index}].flags may only contain i, m, s, x")
    re_flags = 0
    for ch in flags:
        re_flags |= {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE}[ch]
    try:
        compiled = re.compile(pattern, re_flags)
    except re.error as exc:
        raise ConfigError(f"detection.rules[{index}].pattern is invalid: {exc}") from exc
    try:
        compiled.group(group)
    except IndexError as exc:
        raise ConfigError(f"detection.rules[{index}].group does not exist") from exc


def validate_config(data: dict[str, Any]) -> dict[str, Any]:
    """Validate a merged settings dictionary and return it."""
    detection = data.get("detection")
    if not isinstance(detection, dict):
        raise ConfigError("detection must be an object")
    _validate_placeholder_format(str(detection.get("placeholder_format", DEFAULT_PLACEHOLDER_FORMAT)))
    if detection.get("placeholder_mode", "indexed") not in {"indexed", "opaque"}:
        raise ConfigError("detection.placeholder_mode must be indexed or opaque")
    _validate_opaque_placeholder_format(
        str(detection.get("opaque_placeholder_format", "<{category}_REDACTED_{token}>"))
    )
    rules = detection.get("rules", [])
    if not isinstance(rules, list):
        raise ConfigError("detection.rules must be an array")
    for index, rule in enumerate(rules):
        _compile_rule(rule, index)
    allow = detection.get("allow", [])
    if not isinstance(allow, list) or not all(isinstance(item, str) for item in allow):
        raise ConfigError("detection.allow must be an array of strings")
    threshold = detection.get("entropy_threshold", 4.3)
    if not isinstance(threshold, (int, float)) or not 0 <= threshold <= 8:
        raise ConfigError("detection.entropy_threshold must be a number between 0 and 8")

    security = data.get("security")
    if not isinstance(security, dict):
        raise ConfigError("security must be an object")
    if security.get("mode") not in {"balanced", "strict", "custom"}:
        raise ConfigError("security.mode must be balanced, strict, or custom")
    if security.get("sanitizer") not in {"local", "broker"}:
        raise ConfigError("security.sanitizer must be local or broker")
    for key in ("blocked_paths", "allowed_paths", "blocked_commands", "protected_paths"):
        values = security.get(key, [])
        if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
            raise ConfigError(f"security.{key} must be an array of strings")
    for key in ("allow_map", "allow_restore_text", "allow_restore_to_file"):
        if not isinstance(security.get(key, False), bool):
            raise ConfigError(f"security.{key} must be a boolean")
    for index, pattern in enumerate(security.get("blocked_commands", [])):
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ConfigError(f"security.blocked_commands[{index}] is invalid: {exc}") from exc

    vault = data.get("vault")
    if not isinstance(vault, dict):
        raise ConfigError("vault must be an object")
    for key in ("scrypt_n", "scrypt_r", "scrypt_p"):
        value = vault.get(key)
        if not isinstance(value, int) or value <= 0:
            raise ConfigError(f"vault.{key} must be a positive integer")
    if not isinstance(vault.get("allow_env_passphrase", False), bool):
        raise ConfigError("vault.allow_env_passphrase must be a boolean")

    broker = data.get("broker")
    if not isinstance(broker, dict):
        raise ConfigError("broker must be an object")
    profiles = broker.get("profiles", {})
    if not isinstance(profiles, dict):
        raise ConfigError("broker.profiles must be an object")
    for name, profile in profiles.items():
        if not isinstance(name, str) or not name:
            raise ConfigError("broker profile names must be non-empty strings")
        if not isinstance(profile, dict):
            raise ConfigError(f"broker.profiles.{name} must be an object")
        command = profile.get("command")
        if not isinstance(command, list) or not command or not all(isinstance(item, str) for item in command):
            raise ConfigError(f"broker.profiles.{name}.command must be a non-empty array of strings")
        secrets = profile.get("secrets", [])
        if not isinstance(secrets, list) or not all(isinstance(item, str) for item in secrets):
            raise ConfigError(f"broker.profiles.{name}.secrets must be an array of strings")
        env = profile.get("env", {})
        if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
            raise ConfigError(f"broker.profiles.{name}.env must be an object of strings")
        timeout = profile.get("timeout", broker.get("default_timeout", 300))
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ConfigError(f"broker.profiles.{name}.timeout must be positive")
        if "allow_extra_args" in profile and not isinstance(profile["allow_extra_args"], bool):
            raise ConfigError(f"broker.profiles.{name}.allow_extra_args must be a boolean")
        if "inherit_env" in profile and profile["inherit_env"] is not False:
            raise ConfigError(
                f"broker.profiles.{name}.inherit_env must be false; broker profiles use a minimal environment"
            )
        args_pattern = profile.get("args_pattern")
        if args_pattern is not None:
            if not isinstance(args_pattern, str):
                raise ConfigError(f"broker.profiles.{name}.args_pattern must be a string")
            try:
                re.compile(args_pattern)
            except re.error as exc:
                raise ConfigError(f"broker.profiles.{name}.args_pattern is invalid: {exc}") from exc
    return data


def load_settings(
    root: Path | str | None = None,
    *,
    include_project: bool = True,
    global_path: Path | str | None = None,
    project_path: Path | str | None = None,
) -> dict[str, Any]:
    """Load defaults, global settings, and optionally project settings."""
    root_path = Path(root).resolve() if root is not None else Path.cwd().resolve()
    gpath = Path(global_path).expanduser().resolve() if global_path else global_config_path()
    ppath = Path(project_path).expanduser().resolve() if project_path else project_config_path(root_path)

    data = copy.deepcopy(DEFAULT_CONFIG)
    global_data = _read_json(gpath) if gpath.is_file() else {}
    project_data = _read_json(ppath) if include_project and ppath.is_file() and ppath != gpath else {}
    if global_data:
        _deep_merge(data, global_data)
    if project_data:
        _deep_merge(data, project_data)

    # Security controls are monotonic across configuration layers: a project
    # may disable an optional capability, but it cannot re-enable one that the
    # global policy forbids. A globally secure broker policy likewise cannot
    # be weakened by a project file.
    global_security = global_data.get("security", {})
    project_security = project_data.get("security", {})
    global_effective_security = copy.deepcopy(DEFAULT_CONFIG["security"])
    if isinstance(global_security, dict):
        _deep_merge(global_effective_security, global_security)
    project_effective_security = copy.deepcopy(global_effective_security)
    if isinstance(project_security, dict):
        _deep_merge(project_effective_security, project_security)

    # A global strict/broker posture cannot be weakened by a project. The
    # same rule applies to fail-closed and map/restore switches: a project can
    # tighten them, but cannot turn them back on.
    if global_effective_security.get("mode") == "strict":
        data["security"]["mode"] = "strict"
    if global_effective_security.get("fail_closed") is True:
        data["security"]["fail_closed"] = True
    if global_effective_security.get("sanitizer") == "broker":
        data["security"]["sanitizer"] = "broker"

    # The global layer is the trust boundary for optional plaintext
    # restoration. A project may disable it, but only an explicit global
    # policy may enable it. Environment variables are not consulted for this
    # decision.
    for key in ("allow_map", "allow_restore_text", "allow_restore_to_file"):
        if global_effective_security.get(key, False) is False:
            data["security"][key] = False
        if project_effective_security.get(key, False) is False:
            data["security"][key] = False

    # Any effective broker sanitizer is strict and map-free. This is applied
    # after the layer merge so a project cannot opt out merely by leaving
    # ``mode`` or the restore switches at their permissive defaults.
    if data["security"].get("sanitizer") == "broker":
        data["security"]["mode"] = "strict"
        data["security"]["fail_closed"] = True
        data["security"]["allow_map"] = False
        data["security"]["allow_restore_text"] = False
        data["security"]["allow_restore_to_file"] = False

    vault_override = os.environ.get("SCRUB_VAULT")
    if vault_override and vault_override.strip():
        data["vault"]["path"] = vault_override

    return validate_config(data)


def settings_paths(root: Path | str | None = None) -> tuple[Path, Path]:
    root_path = Path(root).resolve() if root is not None else Path.cwd().resolve()
    return global_config_path(), project_config_path(root_path)


def resolve_vault_path(settings: dict[str, Any], root: Path | str | None = None) -> Path:
    root_path = Path(root).resolve() if root is not None else Path.cwd().resolve()
    raw = str(settings.get("vault", {}).get("path") or "").strip()
    if not raw:
        return default_vault_path()
    expanded = os.path.expandvars(os.path.expanduser(raw))
    candidate = Path(expanded)
    if not candidate.is_absolute():
        candidate = root_path / candidate
    return candidate.resolve()


def is_inside(path: Path, root: Path) -> bool:
    try:
        resolved = path.resolve()
        base = root.resolve()
    except OSError:
        return False
    return resolved == base or base in resolved.parents


def write_config(path: Path, data: dict[str, Any] | None = None, *, force: bool = False) -> Path:
    """Write a settings file without ever overwriting one unless force=True."""
    resolved = path.expanduser().resolve()
    if resolved.exists() and not force:
        raise ConfigError(f"Config already exists: {resolved}")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    payload = copy.deepcopy(DEFAULT_CONFIG) if data is None else copy.deepcopy(data)
    validate_config(payload)
    resolved.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return resolved


def _compile_custom_rules(settings: dict[str, Any]) -> tuple[tuple[str, re.Pattern[str], int], ...]:
    compiled: list[tuple[str, re.Pattern[str], int]] = []
    for rule in settings["detection"].get("rules", []):
        flags = 0
        for ch in rule.get("flags", ""):
            flags |= {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE}[ch]
        compiled.append((str(rule["name"]), re.compile(str(rule["pattern"]), flags), int(rule.get("group", 0))))
    return tuple(compiled)


def build_scrub_config(
    settings: dict[str, Any],
    *,
    strict: bool | None = None,
    entropy: bool | None = None,
    allow: tuple[str, ...] = (),
    existing_map: dict[str, str] | None = None,
) -> ScrubConfig:
    """Build an engine config from effective user settings and optional CLI overrides."""
    detection = settings["detection"]
    return ScrubConfig(
        strict=bool(detection.get("strict", False)) if strict is None else strict,
        entropy=bool(detection.get("entropy", False)) if entropy is None else entropy,
        entropy_threshold=float(detection.get("entropy_threshold", 4.3)),
        existing_map=existing_map,
        allow=tuple(str(item) for item in detection.get("allow", [])) + tuple(allow),
        placeholder_format=str(detection.get("placeholder_format", DEFAULT_PLACEHOLDER_FORMAT)),
        placeholder_mode=str(detection.get("placeholder_mode", "indexed")),
        opaque_placeholder_format=str(
            detection.get("opaque_placeholder_format", "<{category}_REDACTED_{token}>")
        ),
        custom_rules=_compile_custom_rules(settings),
    )


def secure_overrides() -> dict[str, Any]:
    """Settings that switch scrub into broker-backed, map-free mode."""
    return {
        "security": {
            "mode": "strict",
            "sanitizer": "broker",
            "fail_closed": True,
            "allow_map": False,
            "allow_restore_text": False,
            "allow_restore_to_file": False,
        }
    }


def apply_overrides(base: dict[str, Any], overrides: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    _deep_merge(merged, overrides)
    return validate_config(merged)
