"""Core secret & PII redaction engine with deterministic, reversible placeholders."""

from __future__ import annotations

import bisect
import fnmatch
import json
import math
import os
import re
import secrets
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

_SAFE_IPS = frozenset({"127.0.0.1", "0.0.0.0", "255.255.255.255"})

# Each rule: (category_label, compiled_regex, value_group_index)
_RULES: tuple[tuple[str, re.Pattern[str], int], ...] = (
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        0,
    ),
    (
        "DB_URL",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://"
            r"[^\s:/?#\"'<>]+:[^\s@\"'<>]+@[^\s\"'<>]+"
        ),
        0,
    ),
    (
        "AUTH_URL",
        re.compile(r"\bhttps?://[^\s:/?#\"'<>]+:[^\s@\"'<>]+@[^\s\"'<>]+"),
        0,
    ),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        0,
    ),
    (
        "API_KEY",
        re.compile(
            r"\b(?:"
            r"sk[_-](?:proj-|ant-api\d+-|live_|test_)?[A-Za-z0-9_-]{20,}"
            r"|rk_(?:live|test)_[A-Za-z0-9]{16,}"
            r"|gh[pousr]_[A-Za-z0-9]{24,}"
            r"|github_pat_[A-Za-z0-9_]{24,}"
            r"|glpat-[A-Za-z0-9_-]{20,}"
            r"|hf_[A-Za-z0-9]{24,}"
            r"|npm_[A-Za-z0-9]{30,}"
            r"|AKIA[0-9A-Z]{16}"
            r"|xox[baprs]-[A-Za-z0-9-]{12,}"
            r"|AIza[0-9A-Za-z_-]{35}"
            r")\b"
        ),
        0,
    ),
    (
        "BEARER",
        re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{16,})"),
        1,
    ),
    (
        "SECRET",
        re.compile(
            r"(?i)(?:['\"]?(?:api_?key|secret(?:_?key)?|token|access_?token|refresh_?token|"
            r"auth_?token|password|passwd|pwd|private_?key|client_?secret|webhook_?secret|"
            r"signing_?secret|db_?pass(?:word)?)['\"]?)"
            r"\s*(?:=|:)\s*['\"]?([^\s'\",;}{)(\[\]]{6,})['\"]?"
        ),
        1,
    ),
    (
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        0,
    ),
    (
        "HOME",
        re.compile(r"(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)"),
        0,
    ),
    (
        "IP",
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
        ),
        0,
    ),
)

_HIGH_ENTROPY_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{28,}\b")


@dataclass(frozen=True)
class ScrubConfig:
    strict: bool = False
    entropy: bool = False
    entropy_threshold: float = 4.3
    existing_map: dict[str, str] | None = None
    allow: tuple[str, ...] = ()
    placeholder_format: str = "<{category}_{index}>"
    placeholder_mode: str = "indexed"
    opaque_placeholder_format: str = "<{category}_REDACTED_{token}>"
    custom_rules: tuple[tuple[str, re.Pattern[str], int], ...] = ()


@dataclass(frozen=True)
class ScrubFinding:
    category: str
    placeholder: str
    count: int


@dataclass
class ScrubResult:
    text: str
    mapping: dict[str, str] = field(default_factory=dict)  # placeholder -> original
    findings: list[ScrubFinding] = field(default_factory=list)

    @property
    def total_redactions(self) -> int:
        return sum(f.count for f in self.findings)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _placeholder_regex(placeholder_format: str) -> re.Pattern[str]:
    escaped = re.escape(placeholder_format)
    escaped = escaped.replace(re.escape("{category}"), r"(?P<category>[A-Z][A-Z0-9_]*)")
    escaped = escaped.replace(re.escape("{index}"), r"(?P<index>\d+)")
    return re.compile(rf"^{escaped}$")


def _opaque_placeholder_regex(placeholder_format: str) -> re.Pattern[str]:
    escaped = re.escape(placeholder_format)
    escaped = escaped.replace(re.escape("{category}"), r"[A-Z][A-Z0-9_]*")
    escaped = escaped.replace(re.escape("{token}"), r"[A-Za-z0-9_-]+")
    return re.compile(rf"^{escaped}$")


def _opaque_placeholder(
    category: str,
    original: str,
    mapping: dict[str, str],
    placeholder_format: str,
) -> str:
    """Create an opaque, stable-per-run placeholder without exposing an index.

    The token is random rather than derived from the secret. A fresh mapping is
    used for every opaque run, so the same secret is consistent inside one
    result but cannot be correlated across independently produced results.
    """
    for _ in range(64):
        token = secrets.token_hex(12)
        placeholder = placeholder_format.format(category=category, token=token)
        if placeholder not in mapping:
            return placeholder
    raise RuntimeError("Unable to allocate an opaque placeholder")


def _is_already_placeholder(value: str, pattern: re.Pattern[str]) -> bool:
    return bool(pattern.fullmatch(value))


def load_allowlist(path: Path) -> tuple[str, ...]:
    """Load allowlist entries or glob patterns from a .scrubignore file."""
    if not path.is_file():
        return ()
    items: list[str] = []
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        items.append(line)
    return tuple(items)


def scrub_text(text: str, config: ScrubConfig | None = None) -> ScrubResult:
    """Redact secrets and PII from text using consistent, reversible placeholders."""
    cfg = config or ScrubConfig()
    if not text:
        return ScrubResult(text="", mapping=dict(cfg.existing_map or {}))

    allow_exact = frozenset(a for a in cfg.allow if not any(c in a for c in "*?["))
    allow_globs = tuple(a for a in cfg.allow if any(c in a for c in "*?["))

    def _is_allowed(val: str) -> bool:
        if val in allow_exact:
            return True
        if allow_globs:
            return any(fnmatch.fnmatchcase(val, pat) for pat in allow_globs)
        return False

    placeholder_re = _placeholder_regex(cfg.placeholder_format)
    opaque_placeholder_re = _opaque_placeholder_regex(cfg.opaque_placeholder_format)
    p_to_orig: dict[str, str] = dict(cfg.existing_map or {})
    orig_to_p: dict[str, str] = {v: k for k, v in p_to_orig.items()}
    counters: dict[str, int] = {}
    for p in p_to_orig:
        m = placeholder_re.fullmatch(p)
        if m:
            cat, num = m.group("category"), int(m.group("index"))
            if num > counters.get(cat, 0):
                counters[cat] = num
    if cfg.placeholder_mode == "opaque":
        # Opaque placeholders are intentionally not reusable across runs. They
        # reveal category/context but never an ordinal or secret-derived token.
        p_to_orig = {}
        orig_to_p = {}
        counters = {}

    def _get_placeholder(category: str, original: str) -> str:
        if original in orig_to_p:
            return orig_to_p[original]
        if cfg.placeholder_mode == "opaque":
            placeholder = _opaque_placeholder(
                category,
                original,
                p_to_orig,
                cfg.opaque_placeholder_format,
            )
        else:
            idx = counters.get(category, 0) + 1
            counters[category] = idx
            placeholder = cfg.placeholder_format.format(category=category, index=idx)
            while placeholder in p_to_orig:
                idx += 1
                counters[category] = idx
                placeholder = cfg.placeholder_format.format(category=category, index=idx)
        p_to_orig[placeholder] = original
        orig_to_p[original] = placeholder
        return placeholder

    # Collect non-overlapping spans using O(log N) interval lookup via bisect
    spans: list[tuple[int, int, str, str]] = []
    acc_starts: list[int] = []
    acc_ends: list[int] = []

    def _try_claim(start: int, end: int) -> bool:
        idx = bisect.bisect_right(acc_starts, start)
        if idx > 0 and acc_ends[idx - 1] > start:
            return False
        if idx < len(acc_starts) and acc_starts[idx] < end:
            return False
        acc_starts.insert(idx, start)
        acc_ends.insert(idx, end)
        return True

    for category, pattern, group_idx in cfg.custom_rules + _RULES:
        for match in pattern.finditer(text):
            s, e = match.span(group_idx)
            val = match.group(group_idx)
            if (
                not val
                or _is_allowed(val)
                or _is_already_placeholder(val, placeholder_re)
                or opaque_placeholder_re.fullmatch(val)
            ):
                continue
            if category == "IP" and not cfg.strict and val in _SAFE_IPS:
                continue
            if category == "SECRET" and val.lower() in {"true", "false", "null", "none", "undefined"}:
                continue
            if _try_claim(s, e):
                spans.append((s, e, category, val))

    if cfg.entropy:
        for match in _HIGH_ENTROPY_TOKEN_RE.finditer(text):
            s, e = match.span(0)
            val = match.group(0)
            if (
                _is_allowed(val)
                or _is_already_placeholder(val, placeholder_re)
                or opaque_placeholder_re.fullmatch(val)
            ):
                continue
            has_digit = any(c.isdigit() for c in val)
            has_upper = any(c.isupper() for c in val)
            has_lower = any(c.islower() for c in val)
            if (has_digit and has_upper and has_lower) and _shannon_entropy(val) >= cfg.entropy_threshold:
                if _try_claim(s, e):
                    spans.append((s, e, "ENTROPY", val))

    if not spans:
        return ScrubResult(text=text, mapping=p_to_orig, findings=[])

    spans.sort(key=lambda item: item[0])

    out_parts: list[str] = []
    counts_by_placeholder: dict[str, tuple[str, int]] = {}
    cursor = 0
    for s, e, category, original in spans:
        out_parts.append(text[cursor:s])
        placeholder = _get_placeholder(category, original)
        out_parts.append(placeholder)
        prev_cat, prev_cnt = counts_by_placeholder.get(placeholder, (category, 0))
        counts_by_placeholder[placeholder] = (prev_cat, prev_cnt + 1)
        cursor = e
    out_parts.append(text[cursor:])

    findings = [
        ScrubFinding(category=cat, placeholder=ph, count=cnt)
        for ph, (cat, cnt) in counts_by_placeholder.items()
    ]
    return ScrubResult(text="".join(out_parts), mapping=p_to_orig, findings=findings)


def restore_text(text: str, mapping: dict[str, str]) -> str:
    """Restore placeholders in text back to their original values using mapping."""
    if not text or not mapping:
        return text
    ordered = sorted(mapping.keys(), key=len, reverse=True)
    pattern = re.compile("|".join(re.escape(k) for k in ordered))
    return pattern.sub(lambda m: mapping[m.group(0)], text)


def save_map(path: Path, mapping: dict[str, str]) -> None:
    """Persist placeholder-to-original mapping atomically with a .bak copy and 0600 permissions."""
    resolved = path.resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    if resolved.is_file():
        backup_path = resolved.with_name(resolved.name + ".bak")
        shutil.copyfile(resolved, backup_path)
        try:
            os.chmod(backup_path, 0o600)
        except OSError:
            pass

    payload = json.dumps({"version": 1, "mapping": mapping}, indent=2, ensure_ascii=False) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=resolved.parent,
            prefix=f".{resolved.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(payload)
            tmp.flush()
            os.fsync(tmp.fileno())
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, resolved)
    except BaseException:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _parse_map_data(data: object, path: Path) -> dict[str, str]:
    if isinstance(data, dict) and "mapping" in data and isinstance(data["mapping"], dict):
        return {str(k): str(v) for k, v in data["mapping"].items()}
    if isinstance(data, dict):
        return {str(k): str(v) for k, v in data.items()}
    raise ValueError(f"Invalid scrub map format in {path}")


def load_map(path: Path) -> dict[str, str]:
    """Load a previously saved placeholder mapping file, falling back to .bak if corrupted."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return _parse_map_data(data, path)
    except (json.JSONDecodeError, ValueError):
        backup_path = path.with_name(path.name + ".bak")
        if backup_path.is_file():
            backup_data = json.loads(backup_path.read_text(encoding="utf-8"))
            return _parse_map_data(backup_data, backup_path)
        raise
