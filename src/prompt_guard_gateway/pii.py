"""High-precision PII & secret redaction engine with Luhn, Mod-97 IBAN, and SessionVault."""

from __future__ import annotations

import math
import re
import time
import uuid
from collections import Counter

from prompt_guard_gateway.models import PIIAction, PIIEntity, PIIEntityType

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?<!\d[\s.-])(?:\+?\d{1,3}[\s.-]?)?"
    r"(?:\(\d{2,4}\)|\d{2,4})[\s.-]\d{3,4}[\s.-]\d{3,4}(?![\w]|[\s.-]\d)"
)
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b")
_SSN_RE = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b")
_IPV4_RE = re.compile(
    r"(?<![A-Za-z0-9])(?<!\d\.)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![A-Za-z0-9]|\.\d)"
)

_API_KEY_PREFIX_RE = re.compile(
    r"\b(?:"
    r"sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}|"
    r"ghp_[A-Za-z0-9]{20,}|"
    r"gho_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{22,}|"
    r"AKIA[0-9A-Z]{16}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")\b"
)
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(?:api_key|secret|access_token|auth_token|password)\s*[:=]\s*['\"]?"
    r"([A-Za-z0-9_./+=-]{16,})['\"]?"
)

_SECRET_ENTITY_TYPES: frozenset[PIIEntityType] = frozenset({"API_KEY"})


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_valid_luhn(digits: str) -> bool:
    """Validate a candidate payment card number using the Luhn checksum algorithm."""
    clean = re.sub(r"\D", "", digits)
    if not (13 <= len(clean) <= 19):
        return False
    # Reject trivial uniform digit sequences like 0000...
    if len(set(clean)) == 1:
        return False

    total = 0
    reverse_digits = [int(d) for d in reversed(clean)]
    for idx, digit in enumerate(reverse_digits):
        if idx % 2 == 1:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += digit
    return total % 10 == 0


def is_valid_iban(iban: str) -> bool:
    """Validate an IBAN using ISO 13616 length and Mod-97 checksum rules."""
    clean = re.sub(r"\s+", "", iban).upper()
    if not (15 <= len(clean) <= 34):
        return False
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", clean):
        return False
    rearranged = clean[4:] + clean[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    remainder = 0
    for ch in numeric:
        remainder = (remainder * 10 + int(ch)) % 97
    return remainder == 1


def is_valid_ssn(area: str, group: str, serial: str) -> bool:
    """Validate US SSN format excluding SSA-reserved invalid prefixes."""
    area_i = int(area)
    if area_i == 0 or area_i == 666 or area_i >= 900:
        return False
    return not (int(group) == 0 or int(serial) == 0)


def is_valid_ipv4(octets: tuple[str, str, str, str]) -> bool:
    return all(0 <= int(o) <= 255 for o in octets)


def _mask_value(entity_type: PIIEntityType, raw: str) -> str:
    if entity_type == "EMAIL" and "@" in raw:
        local, domain = raw.split("@", 1)
        return f"{local[0]}***@{domain}" if local else f"***@{domain}"
    if entity_type in ("CREDIT_CARD", "PHONE"):
        digits = re.sub(r"\D", "", raw)
        return f"***-{digits[-4:]}" if len(digits) >= 4 else "***"
    if entity_type == "SSN":
        return f"***-**-{raw[-4:]}"
    if entity_type == "IBAN":
        clean = re.sub(r"\s+", "", raw)
        return f"{clean[:4]}****{clean[-4:]}"
    if entity_type == "API_KEY":
        return f"{raw[:4]}...{raw[-3:]}" if len(raw) > 8 else "***"
    if entity_type == "IPV4":
        parts = raw.split(".")
        return f"{parts[0]}.{parts[1]}.*.*"
    return f"[MASKED_{entity_type}]"


def _resolve_overlaps(candidates: list[tuple[PIIEntity, str]]) -> list[tuple[PIIEntity, str]]:
    """Keep highest-priority/longest non-overlapping spans."""
    priority: dict[PIIEntityType, int] = {
        "API_KEY": 7,
        "CREDIT_CARD": 6,
        "IBAN": 5,
        "SSN": 4,
        "EMAIL": 3,
        "IPV4": 2,
        "PHONE": 1,
    }
    ordered = sorted(
        candidates,
        key=lambda item: (
            -priority[item[0].entity_type],
            -(item[0].end - item[0].start),
            item[0].start,
        ),
    )
    accepted: list[tuple[PIIEntity, str]] = []
    for entity, raw in ordered:
        overlaps = any(
            not (entity.end <= existing.start or entity.start >= existing.end)
            for existing, _ in accepted
        )
        if not overlaps:
            accepted.append((entity, raw))
    accepted.sort(key=lambda item: item[0].start)
    return accepted


class SessionVault:
    """In-memory, TTL-scoped reversible tokenization vault isolated per session."""

    def __init__(self, *, ttl_seconds: int = 900, max_sessions: int = 1000) -> None:
        self.ttl_seconds = ttl_seconds
        self.max_sessions = max_sessions
        # vault_id -> (expires_at_monotonic, {placeholder: (entity_type, raw_value)})
        self._store: dict[str, tuple[float, dict[str, tuple[PIIEntityType, str]]]] = {}

    def _prune(self) -> None:
        now = time.monotonic()
        expired = [vid for vid, (exp, _) in self._store.items() if exp <= now]
        for vid in expired:
            del self._store[vid]
        while len(self._store) >= self.max_sessions:
            oldest_key = next(iter(self._store))
            del self._store[oldest_key]

    def create(self, mapping: dict[str, tuple[PIIEntityType, str]]) -> str:
        self._prune()
        vault_id = f"vault_{uuid.uuid4().hex[:16]}"
        self._store[vault_id] = (time.monotonic() + self.ttl_seconds, dict(mapping))
        return vault_id

    def rehydrate(
        self,
        vault_id: str,
        text: str,
        *,
        include_secrets: bool = False,
    ) -> tuple[str, int]:
        self._prune()
        entry = self._store.get(vault_id)
        if entry is None:
            return text, 0
        _, mapping = entry
        restored_text = text
        restored_count = 0
        for placeholder, (entity_type, raw_value) in mapping.items():
            if entity_type in _SECRET_ENTITY_TYPES and not include_secrets:
                continue
            if placeholder in restored_text:
                restored_text = restored_text.replace(placeholder, raw_value)
                restored_count += 1
        return restored_text, restored_count


class PIIRedactor:
    """Detects validated PII/secrets and applies redact, mask, or tokenize actions."""

    def __init__(self, vault: SessionVault | None = None) -> None:
        self.vault = vault or SessionVault()

    def _detect_with_values(self, text: str) -> list[tuple[PIIEntity, str]]:
        candidates: list[tuple[PIIEntity, str]] = []

        for m in _API_KEY_PREFIX_RE.finditer(text):
            raw = m.group(0)
            candidates.append(
                (
                    PIIEntity(
                        entity_type="API_KEY",
                        start=m.start(),
                        end=m.end(),
                        confidence=0.98,
                        validation="prefix",
                    ),
                    raw,
                )
            )

        for m in _SECRET_ASSIGN_RE.finditer(text):
            secret_val = m.group(1)
            if shannon_entropy(secret_val) >= 3.5:
                candidates.append(
                    (
                        PIIEntity(
                            entity_type="API_KEY",
                            start=m.start(1),
                            end=m.end(1),
                            confidence=0.88,
                            validation="entropy",
                        ),
                        secret_val,
                    )
                )

        for m in _CARD_RE.finditer(text):
            raw = m.group(0).strip()
            if is_valid_luhn(raw):
                candidates.append(
                    (
                        PIIEntity(
                            entity_type="CREDIT_CARD",
                            start=m.start(),
                            end=m.start() + len(raw),
                            confidence=0.99,
                            validation="luhn",
                        ),
                        raw,
                    )
                )

        for m in _IBAN_RE.finditer(text):
            raw = m.group(0).strip()
            if is_valid_iban(raw):
                candidates.append(
                    (
                        PIIEntity(
                            entity_type="IBAN",
                            start=m.start(),
                            end=m.start() + len(raw),
                            confidence=0.99,
                            validation="mod97",
                        ),
                        raw,
                    )
                )

        for m in _SSN_RE.finditer(text):
            if is_valid_ssn(m.group(1), m.group(2), m.group(3)):
                candidates.append(
                    (
                        PIIEntity(
                            entity_type="SSN",
                            start=m.start(),
                            end=m.end(),
                            confidence=0.95,
                            validation="ssa_rules",
                        ),
                        m.group(0),
                    )
                )

        for m in _EMAIL_RE.finditer(text):
            candidates.append(
                (
                    PIIEntity(
                        entity_type="EMAIL",
                        start=m.start(),
                        end=m.end(),
                        confidence=0.98,
                        validation="rfc_pattern",
                    ),
                    m.group(0),
                )
            )

        for m in _IPV4_RE.finditer(text):
            octets = (m.group(1), m.group(2), m.group(3), m.group(4))
            if is_valid_ipv4(octets):
                candidates.append(
                    (
                        PIIEntity(
                            entity_type="IPV4",
                            start=m.start(),
                            end=m.end(),
                            confidence=0.92,
                            validation="octet_bounds",
                        ),
                        m.group(0),
                    )
                )

        for m in _PHONE_RE.finditer(text):
            raw = m.group(0)
            digits = re.sub(r"\D", "", raw)
            # Avoid matching short dates (YYYY-MM-DD = 8 digits) or version numbers
            if 10 <= len(digits) <= 15:
                candidates.append(
                    (
                        PIIEntity(
                            entity_type="PHONE",
                            start=m.start(),
                            end=m.end(),
                            confidence=0.86,
                            validation="digit_length",
                        ),
                        raw,
                    )
                )

        return _resolve_overlaps(candidates)

    def detect(self, text: str) -> list[PIIEntity]:
        """Return detected & validated PII entities without exposing raw values."""
        return [entity for entity, _ in self._detect_with_values(text)]

    def transform(
        self,
        text: str,
        *,
        action: PIIAction = "tokenize",
    ) -> tuple[str, list[PIIEntity], str | None]:
        """Apply `redact`, `mask`, or reversible `tokenize` transformation."""
        matches = self._detect_with_values(text)
        if not matches:
            return text, [], None

        counters: dict[PIIEntityType, int] = {}
        value_to_placeholder: dict[tuple[PIIEntityType, str], str] = {}
        vault_mapping: dict[str, tuple[PIIEntityType, str]] = {}

        entities_out: list[PIIEntity] = []
        parts: list[str] = []
        cursor = 0

        for entity, raw in matches:
            parts.append(text[cursor : entity.start])
            if action == "redact":
                replacement = f"[REDACTED_{entity.entity_type}]"
            elif action == "mask":
                replacement = _mask_value(entity.entity_type, raw)
            else:
                key = (entity.entity_type, raw)
                if key not in value_to_placeholder:
                    next_num = counters.get(entity.entity_type, 0) + 1
                    counters[entity.entity_type] = next_num
                    placeholder = f"<{entity.entity_type}_{next_num}>"
                    value_to_placeholder[key] = placeholder
                    vault_mapping[placeholder] = (entity.entity_type, raw)
                replacement = value_to_placeholder[key]

            parts.append(replacement)
            entities_out.append(entity.model_copy(update={"replacement": replacement}))
            cursor = entity.end

        parts.append(text[cursor:])
        vault_id = self.vault.create(vault_mapping) if action == "tokenize" else None
        return "".join(parts), entities_out, vault_id
