"""Passphrase-based authenticated encryption for the scrub vault.

The construction is intentionally dependency-free: scrypt derives a 512-bit
master key, the first half drives an HMAC-SHA256 counter-mode keystream, and
the second half authenticates the header, nonce, and ciphertext
(encrypt-then-MAC). It is used only for the local vault file.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
from typing import Any

_AAD = b"scrub-vault-v1"
_VERSION = 1
_MAX_N = 1 << 20
_MAX_R = 32
_MAX_P = 16


class VaultAuthError(ValueError):
    """Raised when a vault cannot be decrypted or was tampered with."""


def _b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64d(value: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, TypeError) as exc:
        raise VaultAuthError("Invalid base64 value in vault") from exc


def _derive_master(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    if not passphrase:
        raise ValueError("Vault passphrase cannot be empty")
    if n < 2 or n & (n - 1) or n > _MAX_N:
        raise ValueError("vault.scrypt_n must be a power of two between 2 and 1048576")
    if not 1 <= r <= _MAX_R or not 1 <= p <= _MAX_P:
        raise ValueError("vault.scrypt_r / scrypt_p out of range")
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=64,
        maxmem=512 * 1024 * 1024,
    )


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


def _header(n: int, r: int, p: int) -> bytes:
    return _AAD + struct.pack(">BIII", _VERSION, n, r, p)


def encrypt_bytes(
    plaintext: bytes,
    passphrase: str,
    *,
    n: int = 32768,
    r: int = 8,
    p: int = 1,
) -> dict[str, Any]:
    """Encrypt bytes and return a JSON-serializable vault envelope."""
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    master = _derive_master(passphrase, salt, n, r, p)
    ciphertext = _keystream_xor(master[:32], nonce, plaintext)
    tag = hmac.new(master[32:], _header(n, r, p) + nonce + ciphertext, hashlib.sha256).digest()
    return {
        "version": _VERSION,
        "kdf": "scrypt",
        "n": n,
        "r": r,
        "p": p,
        "salt": _b64e(salt),
        "nonce": _b64e(nonce),
        "ciphertext": _b64e(ciphertext),
        "tag": _b64e(tag),
    }


def decrypt_bytes(blob: dict[str, Any], passphrase: str) -> bytes:
    """Verify and decrypt a vault envelope."""
    try:
        version = int(blob.get("version", 0))
        n = int(blob["n"])
        r = int(blob["r"])
        p = int(blob["p"])
        salt = _b64d(str(blob["salt"]))
        nonce = _b64d(str(blob["nonce"]))
        ciphertext = _b64d(str(blob["ciphertext"]))
        tag = _b64d(str(blob["tag"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise VaultAuthError("Malformed vault envelope") from exc
    if version != _VERSION or blob.get("kdf") != "scrypt":
        raise VaultAuthError("Unsupported vault format")
    if len(salt) != 16 or len(nonce) != 16 or len(tag) != 32:
        raise VaultAuthError("Malformed vault envelope")
    try:
        master = _derive_master(passphrase, salt, n, r, p)
    except ValueError as exc:
        raise VaultAuthError(str(exc)) from exc
    expected = hmac.new(master[32:], _header(n, r, p) + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, tag):
        raise VaultAuthError("Invalid passphrase or corrupted vault")
    return _keystream_xor(master[:32], nonce, ciphertext)


def encrypt_json(payload: dict[str, Any], passphrase: str, **kwargs: int) -> dict[str, Any]:
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return encrypt_bytes(raw, passphrase, **kwargs)


def decrypt_json(blob: dict[str, Any], passphrase: str) -> dict[str, Any]:
    raw = decrypt_bytes(blob, passphrase)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultAuthError("Vault payload is not valid JSON") from exc
    if not isinstance(data, dict):
        raise VaultAuthError("Vault payload must be an object")
    return data
