# -*- coding: utf-8 -*-
"""Deterministic PII & secret redaction engine with reversible placeholder vault.

Zero external dependencies: relies solely on Python's standard library.
Uses mathematical validators (GB 11643-1999 for Chinese Resident IDs, Luhn for
bank cards) to avoid false positives on order numbers, timestamps, and IDs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import ipaddress
import re
from typing import Any

TOKEN_PREFIX = "⟪PG:"
TOKEN_SUFFIX = "⟫"
TOKEN_RE = re.compile(r"⟪PG:([A-Z0-9_]+):(\d{3,})⟫")

HIGH_SEVERITY_CATEGORIES = frozenset({"PRIVATE_KEY", "API_KEY", "JWT"})

STANDARD_CATEGORIES = (
    "PRIVATE_KEY",
    "API_KEY",
    "JWT",
    "CN_ID",
    "BANK_CARD",
    "EMAIL",
    "CN_PHONE",
    "CUSTOM",
)

STRICT_CATEGORIES = STANDARD_CATEGORIES + ("IPV4",)

CATEGORY_PRIORITY = {
    "PRIVATE_KEY": 100,
    "API_KEY": 95,
    "JWT": 90,
    "CN_ID": 85,
    "BANK_CARD": 80,
    "EMAIL": 75,
    "CN_PHONE": 70,
    "IPV4": 60,
    "CUSTOM": 50,
}

# Pre-compiled patterns
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_API_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_])("
    r"sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|xox[baprs]-[A-Za-z0-9-]{16,}"
    r")(?![A-Za-z0-9_-])"
)
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])"
)
_CN_ID_RE = re.compile(r"(?<![0-9A-Za-z])([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?![0-9A-Za-z])")
_BANK_CARD_RE = re.compile(r"(?<!\d)(\d{4}(?:[ -]?\d{4}){3}(?:[ -]?\d{1,3})?)(?!\d)")
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9._%+-])")
_CN_PHONE_RE = re.compile(r"(?<!\d)((?:\+?86[-\s]?)?1[3-9]\d{9})(?!\d)")
_IPV4_RE = re.compile(r"(?<!\d)((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?!\d)")

_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK_CODES = "10X98765432"


def is_valid_cn_id(value: str) -> bool:
    """Validate 18-digit Chinese Resident ID using GB 11643-1999 checksum + calendar date."""
    if len(value) != 18:
        return False
    body = value[:17]
    if not body.isdigit():
        return False
    try:
        datetime.strptime(value[6:14], "%Y%m%d")
    except ValueError:
        return False
    total = sum(int(ch) * w for ch, w in zip(body, _ID_WEIGHTS))
    expected = _ID_CHECK_CODES[total % 11]
    return value[17].upper() == expected


def is_valid_bank_card(raw: str) -> bool:
    """Validate 16-19 digit bank card number via Luhn algorithm."""
    digits = re.sub(r"[ -]", "", raw)
    if not (16 <= len(digits) <= 19) or not digits.isdigit():
        return False
    # Reject trivial repeated sequences (e.g., 0000... or 1111...)
    if len(set(digits)) <= 2:
        return False
    # Skip valid 18-digit Chinese IDs so they are classified as CN_ID, not BANK_CARD
    if len(digits) == 18 and is_valid_cn_id(digits):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def is_redactable_ipv4(value: str) -> bool:
    """Skip loopback, unspecified, and common documentation/version-like IPs."""
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        return False
    # Skip version-like strings such as 1.0.0.0 or 2.3.1.0
    if value.startswith(("0.", "1.0.", "2.0.")):
        return False
    return True


def mask_preview(category: str, value: str) -> str:
    """Create a safe human-readable preview for audit logs without leaking secrets."""
    if category == "PRIVATE_KEY":
        return "-----BEGIN PRIVATE KEY-----...<redacted>"
    if category == "EMAIL" and "@" in value:
        local, domain = value.split("@", 1)
        head = local[:2] if len(local) > 2 else local[:1]
        return f"{head}***@{domain}"
    if len(value) <= 6:
        return value[:1] + "***"
    if len(value) <= 11:
        return f"{value[:3]}****{value[-2:]}"
    return f"{value[:4]}****{value[-4:]}"


@dataclass(frozen=True)
class DetectionMatch:
    category: str
    start: int
    end: int
    value: str


@dataclass
class VaultState:
    """Serializable per-workspace reversible mapping vault."""

    counters: dict[str, int] = field(default_factory=dict)
    token_to_value: dict[str, str] = field(default_factory=dict)
    value_to_token: dict[str, str] = field(default_factory=dict)
    token_categories: dict[str, str] = field(default_factory=dict)

    def get_or_create_token(self, category: str, raw_value: str) -> str:
        lookup_key = f"{category}::{raw_value}"
        existing = self.value_to_token.get(lookup_key)
        if existing:
            return existing
        seq = self.counters.get(category, 0) + 1
        self.counters[category] = seq
        token = f"{TOKEN_PREFIX}{category}:{seq:03d}{TOKEN_SUFFIX}"
        self.token_to_value[token] = raw_value
        self.value_to_token[lookup_key] = token
        self.token_categories[token] = category
        return token

    def to_dict(self) -> dict[str, Any]:
        return {
            "counters": dict(self.counters),
            "token_to_value": dict(self.token_to_value),
            "value_to_token": dict(self.value_to_token),
            "token_categories": dict(self.token_categories),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "VaultState":
        if not isinstance(data, dict):
            return cls()
        return cls(
            counters=dict(data.get("counters") or {}),
            token_to_value=dict(data.get("token_to_value") or {}),
            value_to_token=dict(data.get("value_to_token") or {}),
            token_categories=dict(data.get("token_categories") or {}),
        )


@dataclass(frozen=True)
class RedactionOutcome:
    redacted_text: str
    detections: tuple[dict[str, str], ...]
    counts_by_category: dict[str, int]
    high_severity_hits: tuple[str, ...]

    @property
    def changed(self) -> bool:
        return bool(self.detections)


@dataclass(frozen=True)
class RestorationOutcome:
    restored_text: str
    restored_count: int
    unknown_tokens: tuple[str, ...]


def detect_sensitive_spans(
    text: str,
    *,
    mode: str = "standard",
    custom_terms: tuple[str, ...] = (),
) -> list[DetectionMatch]:
    """Find non-overlapping sensitive spans ordered left-to-right."""
    if not text or mode == "off":
        return []

    allowed = set(STRICT_CATEGORIES if mode == "strict" else STANDARD_CATEGORIES)
    candidates: list[DetectionMatch] = []

    # Skip spans that are already Privacy Guard placeholders
    existing_tokens = [(m.start(), m.end()) for m in TOKEN_RE.finditer(text)]

    def inside_existing_token(start: int, end: int) -> bool:
        return any(ts <= start and end <= te for ts, te in existing_tokens)

    if "PRIVATE_KEY" in allowed:
        for m in _PEM_PRIVATE_KEY_RE.finditer(text):
            candidates.append(DetectionMatch("PRIVATE_KEY", m.start(), m.end(), m.group(0)))

    if "API_KEY" in allowed:
        for m in _API_KEY_RE.finditer(text):
            candidates.append(DetectionMatch("API_KEY", m.start(1), m.end(1), m.group(1)))

    if "JWT" in allowed:
        for m in _JWT_RE.finditer(text):
            candidates.append(DetectionMatch("JWT", m.start(0), m.end(0), m.group(0)))

    if "CN_ID" in allowed:
        for m in _CN_ID_RE.finditer(text):
            val = m.group(1)
            if is_valid_cn_id(val):
                candidates.append(DetectionMatch("CN_ID", m.start(1), m.end(1), val))

    if "BANK_CARD" in allowed:
        for m in _BANK_CARD_RE.finditer(text):
            val = m.group(1)
            if is_valid_bank_card(val):
                candidates.append(DetectionMatch("BANK_CARD", m.start(1), m.end(1), val))

    if "EMAIL" in allowed:
        for m in _EMAIL_RE.finditer(text):
            candidates.append(DetectionMatch("EMAIL", m.start(1), m.end(1), m.group(1)))

    if "CN_PHONE" in allowed:
        for m in _CN_PHONE_RE.finditer(text):
            candidates.append(DetectionMatch("CN_PHONE", m.start(1), m.end(1), m.group(1)))

    if "IPV4" in allowed:
        for m in _IPV4_RE.finditer(text):
            val = m.group(1)
            if is_redactable_ipv4(val):
                candidates.append(DetectionMatch("IPV4", m.start(1), m.end(1), val))

    if "CUSTOM" in allowed and custom_terms:
        cleaned_terms = sorted(
            {t.strip() for t in custom_terms if isinstance(t, str) and len(t.strip()) >= 2},
            key=len,
            reverse=True,
        )
        if cleaned_terms:
            pattern = re.compile("|".join(re.escape(t) for t in cleaned_terms))
            for m in pattern.finditer(text):
                candidates.append(DetectionMatch("CUSTOM", m.start(), m.end(), m.group(0)))

    # Resolve overlapping spans by priority first, then longest match, then earliest position
    candidates = [c for c in candidates if not inside_existing_token(c.start, c.end)]
    candidates.sort(
        key=lambda c: (
            -CATEGORY_PRIORITY.get(c.category, 0),
            -(c.end - c.start),
            c.start,
        )
    )

    selected: list[DetectionMatch] = []
    for cand in candidates:
        if any(not (cand.end <= s.start or cand.start >= s.end) for s in selected):
            continue
        selected.append(cand)

    selected.sort(key=lambda c: c.start)
    return selected


def redact_text(
    text: str,
    vault: VaultState,
    *,
    mode: str = "standard",
    custom_terms: tuple[str, ...] = (),
) -> RedactionOutcome:
    """Redact sensitive items in text and record reversible mappings in vault."""
    matches = detect_sensitive_spans(text, mode=mode, custom_terms=custom_terms)
    if not matches:
        return RedactionOutcome(
            redacted_text=text,
            detections=(),
            counts_by_category={},
            high_severity_hits=(),
        )

    out_parts: list[str] = []
    cursor = 0
    detections: list[dict[str, str]] = []
    counts: dict[str, int] = {}
    high_hits: list[str] = []

    for match in matches:
        out_parts.append(text[cursor : match.start])
        token = vault.get_or_create_token(match.category, match.value)
        out_parts.append(token)
        cursor = match.end

        counts[match.category] = counts.get(match.category, 0) + 1
        detections.append(
            {
                "category": match.category,
                "token": token,
                "preview": mask_preview(match.category, match.value),
            }
        )
        if match.category in HIGH_SEVERITY_CATEGORIES and match.category not in high_hits:
            high_hits.append(match.category)

    out_parts.append(text[cursor:])
    return RedactionOutcome(
        redacted_text="".join(out_parts),
        detections=tuple(detections),
        counts_by_category=counts,
        high_severity_hits=tuple(high_hits),
    )


def restore_text(
    text: str,
    vault: VaultState,
    *,
    categories: tuple[str, ...] | None = None,
) -> RestorationOutcome:
    """Restore Privacy Guard placeholders back to original values from vault."""
    if not text:
        return RestorationOutcome(restored_text=text, restored_count=0, unknown_tokens=())

    allowed_cats = {c.upper() for c in categories} if categories else None
    restored_count = 0
    unknown: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        nonlocal restored_count
        token = match.group(0)
        cat = match.group(1)
        if allowed_cats is not None and cat not in allowed_cats:
            return token
        original = vault.token_to_value.get(token)
        if original is None:
            if token not in unknown:
                unknown.append(token)
            return token
        restored_count += 1
        return original

    result = TOKEN_RE.sub(_replace, text)
    return RestorationOutcome(
        restored_text=result,
        restored_count=restored_count,
        unknown_tokens=tuple(unknown),
    )
