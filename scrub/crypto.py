"""Passphrase-based authenticated encryption for the scrub vault.

Version 2 uses scrypt (via :mod:`cryptography`) to derive a 256-bit key and
AES-256-GCM as the AEAD. Version 1 is kept for reading existing vaults: scrypt
derives a 512-bit master key, the first half drives an HMAC-SHA256 counter-mode
keystream, and the second half authenticates the header, nonce, and ciphertext.

New vaults are always written as version 2. Use ``scrub vault migrate`` to
re-encrypt a legacy v1 vault.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

_LEGACY_AAD = b"scrub-vault-v1"
_LEGACY_VERSION = 1
_AEAD_VERSION = 2
_AEAD_ALG = "AES-256-GCM"
_KDF = "scrypt"
_MAX_N = 1 << 20
_MAX_R = 32
_MAX_P = 16
_MAX_MEMORY = 512 * 1024 * 1024


class VaultAuthError(ValueError):
    """Raised when a vault cannot be decrypted or was tampered with."""


def _b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64d(value: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, TypeError) as exc:
        raise VaultAuthError("Invalid base64 value in vault") from exc


def _validate_kdf(n: int, r: int, p: int) -> None:
    if n < 2 or n & (n - 1) or n > _MAX_N:
        raise ValueError("vault.scrypt_n must be a power of two between 2 and 1048576")
    if not 1 <= r <= _MAX_R or not 1 <= p <= _MAX_P:
        raise ValueError("vault.scrypt_r / scrypt_p out of range")
    if 128 * n * r > _MAX_MEMORY:
        raise ValueError("vault.scrypt parameters require too much memory")


def _derive_master_legacy(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    if not passphrase:
        raise ValueError("Vault passphrase cannot be empty")
    _validate_kdf(n, r, p)
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=64,
        maxmem=_MAX_MEMORY,
    )


def _derive_key_aead(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    if not passphrase:
        raise ValueError("Vault passphrase cannot be empty")
    _validate_kdf(n, r, p)
    try:
        return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))
    except (ValueError, MemoryError) as exc:
        raise ValueError("Vault key derivation failed") from exc


def _keystream_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    counter = 0
    offset = 0
    while offset < len(data):
        block = hmac.new(key, b"ks" + nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        chunk = data[offset : offset + len(block)]
        for index, byte in enumerate(chunk):
            out[offset + index] = byte ^ block[index]
        offset += len(chunk)
        counter += 1
    return bytes(out)


def _legacy_header(n: int, r: int, p: int) -> bytes:
    return _LEGACY_AAD + struct.pack(">BIII", _LEGACY_VERSION, n, r, p)


def _aead_aad(salt_b64: str, n: int, r: int, p: int) -> bytes:
    header = {
        "alg": _AEAD_ALG,
        "kdf": _KDF,
        "n": n,
        "p": p,
        "r": r,
        "salt": salt_b64,
        "version": _AEAD_VERSION,
    }
    return json.dumps(header, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def encrypt_bytes(
    plaintext: bytes,
    passphrase: str,
    *,
    n: int = 32768,
    r: int = 8,
    p: int = 1,
    version: int = _AEAD_VERSION,
) -> dict[str, Any]:
    """Encrypt bytes and return a JSON-serializable vault envelope.

    ``version=1`` exists only to read and test legacy vaults.
    """
    if version == _LEGACY_VERSION:
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(16)
        master = _derive_master_legacy(passphrase, salt, n, r, p)
        ciphertext = _keystream_xor(master[:32], nonce, plaintext)
        tag = hmac.new(
            master[32:],
            _legacy_header(n, r, p) + nonce + ciphertext,
            hashlib.sha256,
        ).digest()
        return {
            "version": _LEGACY_VERSION,
            "kdf": "scrypt",
            "n": n,
            "r": r,
            "p": p,
            "salt": _b64e(salt),
            "nonce": _b64e(nonce),
            "ciphertext": _b64e(ciphertext),
            "tag": _b64e(tag),
        }
    if version != _AEAD_VERSION:
        raise ValueError(f"Unsupported vault version: {version}")

    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    salt_b64 = _b64e(salt)
    key = _derive_key_aead(passphrase, salt, n, r, p)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, _aead_aad(salt_b64, n, r, p))
    return {
        "version": _AEAD_VERSION,
        "alg": _AEAD_ALG,
        "kdf": _KDF,
        "n": n,
        "r": r,
        "p": p,
        "salt": salt_b64,
        "nonce": _b64e(nonce),
        "ciphertext": _b64e(ciphertext),
    }


def _decrypt_legacy(blob: dict[str, Any], passphrase: str) -> bytes:
    try:
        n = int(blob["n"])
        r = int(blob["r"])
        p = int(blob["p"])
        salt = _b64d(str(blob["salt"]))
        nonce = _b64d(str(blob["nonce"]))
        ciphertext = _b64d(str(blob["ciphertext"]))
        tag = _b64d(str(blob["tag"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise VaultAuthError("Malformed vault envelope") from exc
    if blob.get("kdf") != _KDF:
        raise VaultAuthError("Unsupported vault format")
    if len(salt) != 16 or len(nonce) != 16 or len(tag) != 32:
        raise VaultAuthError("Malformed vault envelope")
    try:
        master = _derive_master_legacy(passphrase, salt, n, r, p)
    except ValueError as exc:
        raise VaultAuthError(str(exc)) from exc
    expected = hmac.new(
        master[32:],
        _legacy_header(n, r, p) + nonce + ciphertext,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(expected, tag):
        raise VaultAuthError("Invalid passphrase or corrupted vault")
    return _keystream_xor(master[:32], nonce, ciphertext)


def _decrypt_aead(blob: dict[str, Any], passphrase: str) -> bytes:
    try:
        n = int(blob["n"])
        r = int(blob["r"])
        p = int(blob["p"])
        salt_b64 = str(blob["salt"])
        salt = _b64d(salt_b64)
        nonce = _b64d(str(blob["nonce"]))
        ciphertext = _b64d(str(blob["ciphertext"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise VaultAuthError("Malformed vault envelope") from exc
    if blob.get("kdf") != _KDF or blob.get("alg") != _AEAD_ALG:
        raise VaultAuthError("Unsupported vault format")
    if len(salt) != 16 or len(nonce) != 12 or len(ciphertext) < 16:
        raise VaultAuthError("Malformed vault envelope")
    try:
        key = _derive_key_aead(passphrase, salt, n, r, p)
        return AESGCM(key).decrypt(nonce, ciphertext, _aead_aad(salt_b64, n, r, p))
    except InvalidTag as exc:
        raise VaultAuthError("Invalid passphrase or corrupted vault") from exc
    except (ValueError, TypeError) as exc:
        raise VaultAuthError(str(exc)) from exc


def decrypt_bytes(blob: dict[str, Any], passphrase: str) -> bytes:
    """Verify and decrypt a v1 or v2 vault envelope."""
    try:
        version = int(blob.get("version", 0))
    except (TypeError, ValueError) as exc:
        raise VaultAuthError("Malformed vault envelope") from exc
    if version == _LEGACY_VERSION:
        return _decrypt_legacy(blob, passphrase)
    if version == _AEAD_VERSION:
        return _decrypt_aead(blob, passphrase)
    raise VaultAuthError("Unsupported vault format")


def encrypt_json(
    payload: dict[str, Any],
    passphrase: str,
    *,
    version: int = _AEAD_VERSION,
    **kwargs: int,
) -> dict[str, Any]:
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return encrypt_bytes(raw, passphrase, version=version, **kwargs)


def decrypt_json(blob: dict[str, Any], passphrase: str) -> dict[str, Any]:
    raw = decrypt_bytes(blob, passphrase)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultAuthError("Vault payload is not valid JSON") from exc
    if not isinstance(data, dict):
        raise VaultAuthError("Vault payload must be an object")
    return data
