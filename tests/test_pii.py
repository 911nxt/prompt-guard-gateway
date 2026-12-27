"""Tests for PII detection, Luhn/Mod-97 checksums, secret scanning, and SessionVault."""

from __future__ import annotations

from prompt_guard_gateway.pii import PIIRedactor, is_valid_iban, is_valid_luhn, shannon_entropy


def test_luhn_validation_accepts_valid_and_rejects_fake_tracking_number() -> None:
    assert is_valid_luhn("4532-0151-1283-0366") is True
    assert is_valid_luhn("4000 0000 0000 0001") is False
    assert is_valid_luhn("0000000000000000") is False


def test_iban_mod97_validation() -> None:
    assert is_valid_iban("DE89370400440532013000") is True
    assert is_valid_iban("DE00370400440532013000") is False


def test_detects_api_keys_jwt_and_high_entropy_secret() -> None:
    redactor = PIIRedactor()
    sample = (
        "OpenAI=sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz "
        "GH=ghp_1234567890abcdefghijklmnopqrstuvwx "
        "AWS=AKIAIOSFODNN7EXAMPLE "
        "JWT=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U "
        "api_key=x9K!mP2qR7sT4vW8yZ1aB6cD"
    )
    assert shannon_entropy("x9K!mP2qR7sT4vW8yZ1aB6cD") >= 3.5
    entities = redactor.detect(sample)
    api_keys = [e for e in entities if e.entity_type == "API_KEY"]
    assert len(api_keys) >= 4


def test_non_luhn_16_digit_order_not_flagged_as_card() -> None:
    redactor = PIIRedactor()
    entities = redactor.detect("Order 4000 0000 0000 0001 shipped on 2026-12-01 v1.2.3.")
    assert entities == []


def test_tokenize_and_rehydrate_round_trip() -> None:
    redactor = PIIRedactor()
    raw = (
        "Email alice@example.com or wire DE89370400440532013000 "
        "with key sk-proj-AbCdEf1234567890GhIjKlMnOp."
    )
    tokenized, entities, vault_id = redactor.transform(raw, action="tokenize")

    assert vault_id is not None
    assert "alice@example.com" not in tokenized
    assert "DE89370400440532013000" not in tokenized
    assert "sk-proj-" not in tokenized
    assert "<EMAIL_1>" in tokenized
    assert "<IBAN_1>" in tokenized
    assert "<API_KEY_1>" in tokenized
    assert len(entities) == 3

    # Default rehydrate restores PII but keeps raw API secrets withheld
    restored_safe, count_safe = redactor.vault.rehydrate(vault_id, tokenized, include_secrets=False)
    assert "alice@example.com" in restored_safe
    assert "DE89370400440532013000" in restored_safe
    assert "sk-proj-" not in restored_safe
    assert count_safe == 2

    # Explicit include_secrets=True restores everything for authorized callers
    restored_all, count_all = redactor.vault.rehydrate(vault_id, tokenized, include_secrets=True)
    assert restored_all == raw
    assert count_all == 3


def test_redact_and_mask_modes() -> None:
    redactor = PIIRedactor()
    raw = "Reach bob.smith@example.com or 4532-0151-1283-0366."
    redacted, _, vid_r = redactor.transform(raw, action="redact")
    assert vid_r is None
    assert "[REDACTED_EMAIL]" in redacted
    assert "[REDACTED_CREDIT_CARD]" in redacted

    masked, _, vid_m = redactor.transform(raw, action="mask")
    assert vid_m is None
    assert "b***@example.com" in masked
    assert "***-0366" in masked
