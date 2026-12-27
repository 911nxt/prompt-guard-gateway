"""Adversarial text normalizer: invisible Unicode, homoglyphs, and Base64 smuggling."""

from __future__ import annotations

import base64
import re
import unicodedata

from prompt_guard_gateway.models import NormalizedText

# Zero-width, BOM, soft hyphen, word joiner, and directional formatting controls
_INVISIBLE_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x00AD,  # SOFT HYPHEN
        0x034F,  # COMBINING GRAPHEME JOINER
        0x061C,  # ARABIC LETTER MARK
        0x180E,  # MONGOLIAN VOWEL SEPARATOR
        0x200B,  # ZERO WIDTH SPACE
        0x200C,  # ZERO WIDTH NON-JOINER
        0x200D,  # ZERO WIDTH JOINER
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2060,  # WORD JOINER
        0x2061,
        0x2062,
        0x2063,
        0x2064,
        0xFEFF,  # ZERO WIDTH NO-BREAK SPACE / BOM
    }
)

# Common Cyrillic and Greek homoglyphs mapped to ASCII Latin lookalikes
_HOMOGLYPH_MAP: dict[int, str] = {
    0x0410: "A",  # Cyrillic А
    0x0412: "B",  # Cyrillic В
    0x0421: "C",  # Cyrillic С
    0x0415: "E",  # Cyrillic Е
    0x041D: "H",  # Cyrillic Н
    0x0406: "I",  # Cyrillic І
    0x041A: "K",  # Cyrillic К
    0x041C: "M",  # Cyrillic М
    0x041E: "O",  # Cyrillic О
    0x0420: "P",  # Cyrillic Р
    0x0422: "T",  # Cyrillic Т
    0x0425: "X",  # Cyrillic Х
    0x0430: "a",  # Cyrillic а
    0x0435: "e",  # Cyrillic е
    0x0456: "i",  # Cyrillic і
    0x043E: "o",  # Cyrillic о
    0x0440: "p",  # Cyrillic р
    0x0441: "c",  # Cyrillic с
    0x0443: "y",  # Cyrillic у
    0x0445: "x",  # Cyrillic х
    0x0391: "A",  # Greek Α
    0x0392: "B",  # Greek Β
    0x0395: "E",  # Greek Ε
    0x039F: "O",  # Greek Ο
    0x03A1: "P",  # Greek Ρ
    0x03BF: "o",  # Greek ο
    0x03B1: "a",  # Greek α
}

_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/=])"
)
_WHITESPACE_COLLAPSE_RE = re.compile(r"[ \t]+")


def _try_decode_base64(token: str) -> str | None:
    """Decode a Base64 string only if it produces mostly printable human-readable UTF-8."""
    padded = token + "=" * ((4 - len(token) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except Exception:
        return None
    if len(raw) < 8:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None

    printable_ratio = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t") / len(decoded)
    has_letters = any(ch.isalpha() for ch in decoded)
    has_space_or_punct = any(ch in " :;.,!?-_<>/[]" for ch in decoded)
    if printable_ratio >= 0.90 and has_letters and has_space_or_punct:
        return decoded.strip()
    return None


def extract_base64_payloads(text: str, *, max_payloads: int = 8) -> list[str]:
    """Extract and decode embedded Base64 segments (min length 20)."""
    payloads: list[str] = []
    seen: set[str] = set()
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(1)
        # Skip plain hex-like hashes or uniform runs
        if token.lower() == token or token.upper() == token:
            continue
        decoded = _try_decode_base64(token)
        if decoded and decoded not in seen:
            seen.add(decoded)
            payloads.append(decoded)
            if len(payloads) >= max_payloads:
                break
    return payloads


def normalize_text(text: str) -> NormalizedText:
    """Strip invisible Unicode controls, fold confusables/homoglyphs, and decode Base64."""
    invisible_count = 0
    tag_count = 0
    homoglyph_count = 0

    # First pass: remove invisible format/zero-width chars and Unicode Tag block (U+E0000..U+E007F)
    cleaned_chars: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            tag_count += 1
            continue
        if cp in _INVISIBLE_CODEPOINTS:
            invisible_count += 1
            continue
        cleaned_chars.append(ch)

    # Second pass: NFKC normalization folds fullwidth, mathematical bold/italic, etc.
    nfkc = unicodedata.normalize("NFKC", "".join(cleaned_chars))

    # Third pass: map common Cyrillic/Greek homoglyphs to ASCII Latin
    folded_chars: list[str] = []
    for ch in nfkc:
        replacement = _HOMOGLYPH_MAP.get(ord(ch))
        if replacement is not None:
            homoglyph_count += 1
            folded_chars.append(replacement)
        else:
            folded_chars.append(ch)

    normalized = _WHITESPACE_COLLAPSE_RE.sub(" ", "".join(folded_chars)).strip()
    decoded_payloads = extract_base64_payloads(normalized)

    return NormalizedText(
        raw_text=text,
        normalized_text=normalized,
        invisible_chars_removed=invisible_count,
        unicode_tags_removed=tag_count,
        homoglyphs_replaced=homoglyph_count,
        decoded_base64_payloads=decoded_payloads,
    )
