"""Encrypted local vault for named secrets.

The vault file is always encrypted with a passphrase and lives outside the
project workspace by default. The CLI never exposes a command that prints
stored values; the broker decrypts the vault in memory and only injects
secrets into approved child processes.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .crypto import VaultAuthError, decrypt_json, encrypt_json
from .config import is_inside, resolve_vault_path

_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class VaultError(ValueError):
    """Raised for vault path, format, or content errors."""


def validate_secret_name(name: str) -> str:
    if not _NAME_RE.fullmatch(name):
        raise VaultError("Secret names must match [A-Za-z_][A-Za-z0-9_]*")
    return name


def validate_passphrase(passphrase: str) -> str:
    """Reject trivially weak passphrases for new vaults and rotations."""
    if not isinstance(passphrase, str) or len(passphrase) < 12:
        raise VaultError("Vault passphrase must be at least 12 characters")
    if not passphrase.strip():
        raise VaultError("Vault passphrase cannot be blank")
    return passphrase


def ensure_outside_workspace(path: Path, root: Path) -> None:
    if is_inside(path, root):
        raise VaultError(
            f"Vault must live outside the project workspace: {path}. "
            "Set vault.path to a private directory or SCRUB_VAULT."
        )


class Vault:
    """A passphrase-encrypted mapping of secret names to values."""

    def __init__(
        self,
        path: Path,
        passphrase: str,
        secrets_map: dict[str, str] | None = None,
        *,
        scrypt_n: int = 32768,
        scrypt_r: int = 8,
        scrypt_p: int = 1,
        version: int = 2,
    ) -> None:
        self.path = path.expanduser().resolve()
        self._passphrase = passphrase
        self._secrets: dict[str, str] = dict(secrets_map or {})
        self.scrypt_n = scrypt_n
        self.scrypt_r = scrypt_r
        self.scrypt_p = scrypt_p
        self._version = version

    @classmethod
    def create(
        cls,
        path: Path,
        passphrase: str,
        *,
        force: bool = False,
        scrypt_n: int = 32768,
        scrypt_r: int = 8,
        scrypt_p: int = 1,
    ) -> "Vault":
        validate_passphrase(passphrase)
        resolved = path.expanduser().resolve()
        if resolved.exists() and not force:
            raise VaultError(f"Vault already exists: {resolved}")
        vault = cls(
            resolved,
            passphrase,
            {},
            scrypt_n=scrypt_n,
            scrypt_r=scrypt_r,
            scrypt_p=scrypt_p,
        )
        vault.save()
        return vault

    @classmethod
    def load(
        cls,
        path: Path,
        passphrase: str,
        *,
        scrypt_n: int = 32768,
        scrypt_r: int = 8,
        scrypt_p: int = 1,
    ) -> "Vault":
        resolved = path.expanduser().resolve()
        if not resolved.is_file():
            raise VaultError(f"Vault not found: {resolved}")
        try:
            envelope = json.loads(resolved.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise VaultError(f"Cannot read vault {resolved}: {exc}") from exc
        if not isinstance(envelope, dict):
            raise VaultError("Vault file must contain a JSON object")
        try:
            version = int(envelope.get("version", 1))
        except (TypeError, ValueError) as exc:
            raise VaultError("Vault file has an invalid version") from exc
        if version not in (1, 2):
            raise VaultError(f"Unsupported vault version: {version}")
        data = decrypt_json(envelope, passphrase)
        secrets_map = data.get("secrets")
        if not isinstance(secrets_map, dict) or not all(
            isinstance(key, str) and isinstance(value, str) for key, value in secrets_map.items()
        ):
            raise VaultError("Vault payload has an invalid secrets map")
        return cls(
            resolved,
            passphrase,
            {str(key): str(value) for key, value in secrets_map.items()},
            scrypt_n=int(envelope.get("n", scrypt_n)),
            scrypt_r=int(envelope.get("r", scrypt_r)),
            scrypt_p=int(envelope.get("p", scrypt_p)),
            version=version,
        )

    @classmethod
    def load_with_settings(cls, settings: dict[str, Any], root: Path, passphrase: str) -> "Vault":
        vault_cfg = settings["vault"]
        return cls.load(
            resolve_vault_path(settings, root),
            passphrase,
            scrypt_n=int(vault_cfg["scrypt_n"]),
            scrypt_r=int(vault_cfg["scrypt_r"]),
            scrypt_p=int(vault_cfg["scrypt_p"]),
        )

    @property
    def names(self) -> list[str]:
        return sorted(self._secrets)

    def __contains__(self, name: str) -> bool:
        return name in self._secrets

    def get(self, name: str) -> str:
        try:
            return self._secrets[name]
        except KeyError as exc:
            raise VaultError(f"Secret not found in vault: {name}") from exc

    def values_for(self, names: Iterable[str]) -> dict[str, str]:
        return {name: self.get(name) for name in names}

    def as_mapping(self) -> dict[str, str]:
        """Return a copy for the broker only. Never expose this through MCP or the CLI."""
        return dict(self._secrets)

    def set(self, name: str, value: str) -> None:
        validate_secret_name(name)
        if not value:
            raise VaultError("Secret value cannot be empty")
        self._secrets[name] = value
        self.save()

    def remove(self, name: str) -> bool:
        if name not in self._secrets:
            return False
        del self._secrets[name]
        self.save()
        return True

    def _payload(self) -> dict[str, Any]:
        return {
            "version": self._version,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "secrets": self._secrets,
        }

    def _write_temp(self, raw: str) -> Path:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp:
                tmp_path = Path(tmp.name)
                tmp.write(raw)
                tmp.flush()
                os.fsync(tmp.fileno())
        except BaseException:
            if "tmp_path" in locals():
                tmp_path.unlink(missing_ok=True)
            raise
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        return tmp_path

    def _commit_temp(self, tmp_path: Path) -> None:
        try:
            os.replace(tmp_path, self.path)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

    def save(self) -> None:
        payload = self._payload()
        envelope = encrypt_json(
            payload,
            self._passphrase,
            version=self._version,
            n=self.scrypt_n,
            r=self.scrypt_r,
            p=self.scrypt_p,
        )
        raw = json.dumps(envelope, indent=2, ensure_ascii=False) + "\n"
        self._commit_temp(self._write_temp(raw))

    def backup_path(self) -> Path:
        backup = self.path.with_name(self.path.name + ".v1.bak")
        if backup.exists():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
            backup = self.path.with_name(f"{self.path.name}.v1.{stamp}.bak")
        return backup

    def _verify_file(self, path: Path, payload: dict[str, Any]) -> None:
        envelope = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(envelope, dict) or int(envelope.get("version", 0)) != 2:
            raise VaultError("Migrated vault is not version 2")
        if decrypt_json(envelope, self._passphrase) != payload:
            raise VaultError("Migrated vault failed verification")

    def migrate(self) -> Path | None:
        """Re-encrypt a legacy v1 vault as AEAD v2 with a verified backup."""
        if self._version >= 2:
            return None
        payload = self._payload()
        payload["version"] = 2
        envelope = encrypt_json(
            payload,
            self._passphrase,
            version=2,
            n=self.scrypt_n,
            r=self.scrypt_r,
            p=self.scrypt_p,
        )
        raw = json.dumps(envelope, indent=2, ensure_ascii=False) + "\n"
        tmp_path = self._write_temp(raw)
        try:
            if decrypt_json(json.loads(raw), self._passphrase) != payload:
                raise VaultError("Migration verification failed")
            backup = self.backup_path()
            shutil.copy2(self.path, backup)
            try:
                os.chmod(backup, 0o600)
            except OSError:
                pass
            try:
                self._commit_temp(tmp_path)
                self._verify_file(self.path, payload)
            except BaseException:
                restore = self._write_temp(backup.read_text(encoding="utf-8"))
                self._commit_temp(restore)
                raise
        finally:
            tmp_path.unlink(missing_ok=True)
        self._version = 2
        return backup

    def rotate(self, new_passphrase: str) -> None:
        validate_passphrase(new_passphrase)
        self._passphrase = new_passphrase
        self.save()

    def import_env(self, env_path: Path, *, to_example: Path | None = None) -> list[str]:
        """Import KEY=VALUE pairs from a dotenv file without printing values."""
        mapping = parse_dotenv(env_path)
        if not mapping:
            raise VaultError(f"No KEY=VALUE entries found in {env_path}")
        for name, value in mapping.items():
            validate_secret_name(name)
            if value:
                self._secrets[name] = value
        self.save()
        if to_example is not None:
            write_example(to_example, sorted(mapping))
        return sorted(mapping)


def parse_dotenv(path: Path) -> dict[str, str]:
    if not path.is_file():
        raise VaultError(f"Env file not found: {path}")
    result: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        name, value = line.split("=", 1)
        name = name.strip()
        value = value.strip()
        if not _NAME_RE.fullmatch(name):
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        result[name] = value
    return result


def write_example(path: Path, names: Iterable[str]) -> None:
    lines = ["# Generated by scrub. Values live in the encrypted vault; do not put real secrets here."]
    for name in names:
        lines.append(f"{name}=<{name}>")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


__all__ = [
    "Vault",
    "VaultAuthError",
    "VaultError",
    "ensure_outside_workspace",
    "parse_dotenv",
    "resolve_vault_path",
    "validate_secret_name",
    "write_example",
]
