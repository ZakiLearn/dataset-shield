"""Unit tests for dataset_shield.rules detection, validation, masking, and ignore config."""

from __future__ import annotations

from pathlib import Path

import pytest

from dataset_shield.rules import (
    IgnoreConfig,
    mask_secret,
    scan_text,
    shannon_entropy,
    validate_luhn,
    validate_nik,
    validate_raw_npwp,
)
from tests.fixtures.generate_mock import build_synthetic_values


@pytest.fixture()
def fake() -> dict[str, str]:
    return build_synthetic_values()


def _rules(text: str, key_name: str | None = None, **kwargs) -> list[str]:
    return [span.rule for span in scan_text(text, key_name=key_name, **kwargs)]


class TestSecretsAndSpanDedup:
    def test_all_secret_rules_detected_once(self, fake: dict[str, str]) -> None:
        assert _rules(fake["private_key"]) == ["PRIVATE_KEY"]
        assert _rules(fake["anthropic_key"]) == ["ANTHROPIC_KEY"]
        assert _rules(fake["stripe_key"]) == ["STRIPE_KEY"]
        assert _rules(fake["github_pat_fine"]) == ["GITHUB_PAT"]
        assert _rules(fake["github_pat_classic"]) == ["GITHUB_PAT"]
        assert _rules(fake["aws_key"]) == ["AWS_ACCESS_KEY"]
        assert _rules(fake["openai_proj_key"]) == ["OPENAI_KEY"]
        assert _rules(fake["openai_legacy_key"]) == ["OPENAI_KEY"]
        assert _rules(fake["jwt"]) == ["GENERIC_JWT"]

    def test_overlapping_prefixes_never_double_counted(self, fake: dict[str, str]) -> None:
        combined = f"{fake['anthropic_key']} {fake['stripe_key']} {fake['openai_proj_key']} {fake['openai_legacy_key']}"
        spans = scan_text(combined)
        rules = [s.rule for s in spans]
        assert rules == ["ANTHROPIC_KEY", "STRIPE_KEY", "OPENAI_KEY", "OPENAI_KEY"]


class TestPIIValidators:
    def test_email_and_rfc1918_ips(self, fake: dict[str, str]) -> None:
        assert _rules(fake["email"]) == ["EMAIL"]
        assert _rules("alice@example.com: hello world") == ["EMAIL"]
        assert _rules("git@github.com:org/repo.git") == []
        assert _rules("git@gitlab.com:user/project") == []
        assert _rules(fake["internal_ip_10"]) == ["IPV4_INTERNAL"]
        assert _rules(fake["internal_ip_172"]) == ["IPV4_INTERNAL"]
        assert _rules(fake["internal_ip_192"]) == ["IPV4_INTERNAL"]
        assert _rules(fake["public_ip"]) == []
        assert _rules("172.15.0.1 and 172.32.0.1") == []
        assert _rules("10.0.0.1.9") == []

    def test_phones_global_and_indonesian(self, fake: dict[str, str]) -> None:
        assert _rules(fake["phone_id_intl"]) == ["PHONE"]
        assert _rules(fake["phone_id_local"]) == ["PHONE"]
        assert _rules(fake["phone_e164"]) == ["PHONE"]
        assert _rules("+1234") == []

    def test_credit_card_luhn(self, fake: dict[str, str]) -> None:
        assert validate_luhn(fake["valid_card"]) is True
        assert validate_luhn(fake["invalid_card"]) is False
        assert validate_luhn("4444444444444444") is False
        assert _rules(f"card={fake['valid_card']}") == ["CREDIT_CARD"]
        assert _rules(f"card={fake['invalid_card']}") == []
        # Unformatted 16-digit value inside an NIK key must not collide with CREDIT_CARD.
        assert validate_luhn(fake["valid_card"], key_name="nik") is False

    def test_nik_male_female_and_invalid(self, fake: dict[str, str]) -> None:
        assert validate_nik(fake["nik_male"]) is True
        assert validate_nik(fake["nik_female"]) is True  # DD=55 (15 + 40 female encoding)
        assert validate_nik("0071011203990001") is False  # province 00
        assert validate_nik("3200011203990001") is False  # city 00
        assert validate_nik("3271001203990001") is False  # district 00
        assert validate_nik("3271013203990001") is False  # day 32 invalid
        assert validate_nik("3271014003990001") is False  # day 40 invalid
        assert validate_nik("3271017203990001") is False  # day 72 invalid
        assert validate_nik("3271011213990001") is False  # month 13 invalid
        assert validate_nik("3271013102990001") is False  # Feb 31 invalid
        assert validate_nik("3271011203990000") is False  # serial 0000 invalid
        # Invalid province codes (e.g., 41 from dummy card 4111111111111112, 20, 99).
        assert validate_nik("4111111111111112") is False
        assert validate_nik("2071011203990001") is False
        assert validate_nik("9971011203990001") is False
        assert _rules("order 4111111111111112 shipped") == []
        # Valid provinces including Papua Tengah (94).
        assert validate_nik("9401011203990001") is True
        assert _rules(fake["nik_male"], key_name="ktp") == ["NIK"]
        assert _rules(fake["nik_female"], key_name="ktp_female") == ["NIK"]

    def test_npwp_formatted_raw_and_no_nik_collision(self, fake: dict[str, str]) -> None:
        assert _rules(fake["npwp_formatted"]) == ["NPWP"]
        assert validate_raw_npwp(fake["npwp_raw_15"], "npwp_legacy") is True
        assert validate_raw_npwp(fake["npwp_raw_15"], "order_id") is False
        assert validate_raw_npwp(fake["npwp_raw_16"], "npwp_number") is True
        assert validate_raw_npwp(fake["npwp_raw_16"], "nik") is False
        assert _rules(fake["npwp_raw_15"], key_name="npwp_legacy") == ["NPWP"]
        assert _rules(fake["npwp_raw_16"], key_name="npwp_number") == ["NPWP"]
        # Outside NPWP keys, 16-digit valid NIK resolves to NIK, never NPWP.
        assert _rules(fake["npwp_raw_16"], key_name="citizen_nik") == ["NIK"]


class TestEntropyAndInjection:
    def test_shannon_entropy_fallback(self, fake: dict[str, str]) -> None:
        assert shannon_entropy("") == 0.0
        assert shannon_entropy("aaaaaaaaaa") == 0.0
        assert shannon_entropy(fake["high_entropy_secret"]) >= 4.2
        assert _rules(fake["high_entropy_secret"], key_name="api_key") == ["HIGH_ENTROPY_SECRET"]
        assert _rules(fake["high_entropy_secret"], key_name="notes") == []
        assert _rules(fake["prose_in_secret_key"], key_name="password") == []
        # Higher-priority secret match skips entropy fallback.
        assert _rules(fake["openai_proj_key"], key_name="api_key") == ["OPENAI_KEY"]
        # Redacted placeholder must never re-trigger entropy.
        assert _rules("[REDACTED_HIGH_ENTROPY_SECRET]", key_name="api_key") == []
        # Custom threshold suppresses borderline values.
        assert _rules(fake["high_entropy_secret"], key_name="api_key", entropy_threshold=6.0) == []

    def test_prompt_injection_and_zero_width(self, fake: dict[str, str]) -> None:
        assert _rules(fake["prompt_injection"]) == ["PROMPT_INJECTION"]
        assert _rules(fake["prompt_injection_alt"]) == ["PROMPT_INJECTION"]
        assert _rules(fake["zero_width"]) == ["ZERO_WIDTH_CHAR"]


class TestMaskingAndIgnoreConfig:
    def test_mask_secret_never_leaks_raw(self, fake: dict[str, str]) -> None:
        assert mask_secret("short") == "****"
        assert mask_secret("12345678") == "****"
        assert mask_secret("1234567890") == "12****90"
        masked_openai = mask_secret(fake["openai_proj_key"], "OPENAI_KEY")
        assert masked_openai.startswith("sk-proj-****")
        assert masked_openai.endswith(fake["openai_proj_key"][-4:])
        assert fake["openai_proj_key"] not in masked_openai
        assert mask_secret("\u200b\u200c", "ZERO_WIDTH_CHAR") == "<zero-width:2 chars>"

    def test_datasetshieldignore_syntax(self, tmp_path: Path) -> None:
        ignore_file = tmp_path / ".datasetshieldignore"
        ignore_file.write_text(
            "\n".join(
                [
                    "# Comment line",
                    "",
                    "IPV4_INTERNAL",
                    "fixtures/*.csv",
                    "EMAIL:notes/safe.jsonl",
                ]
            ),
            encoding="utf-8",
        )
        cfg = IgnoreConfig.from_file(ignore_file)
        assert cfg.should_skip_file(tmp_path / "fixtures" / "demo.csv", root=tmp_path) is True
        assert cfg.should_skip_file(tmp_path / "data" / "demo.jsonl", root=tmp_path) is False
        assert "IPV4_INTERNAL" in cfg.ignored_rules_for_file(tmp_path / "a.jsonl", root=tmp_path)
        assert "EMAIL" in cfg.ignored_rules_for_file(tmp_path / "notes" / "safe.jsonl", root=tmp_path)
        assert "EMAIL" not in cfg.ignored_rules_for_file(tmp_path / "data" / "prod.jsonl", root=tmp_path)


def test_rust_python_engine_parity(fake: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("dataset_shield_native")
    from dataset_shield.scanner import redact_text

    samples: list[tuple[str, str | None]] = [
        (value, None) for value in fake.values()
    ] + [
        (f"{fake['anthropic_key']} {fake['stripe_key']} {fake['openai_proj_key']} {fake['openai_legacy_key']}", None),
        ("git@github.com:org/repo.git alice@example.com: hi", None),
        ("order 4111111111111112 shipped", None),
        (fake["nik_male"], "ktp"),
        (fake["nik_female"], "ktp_female"),
        (fake["npwp_raw_15"], "npwp_legacy"),
        (fake["npwp_raw_16"], "npwp_number"),
        (fake["npwp_raw_16"], "citizen_nik"),
        (fake["high_entropy_secret"], "api_key"),
        (fake["prose_in_secret_key"], "password"),
        (fake["valid_card"], "nik"),
        (fake["valid_card"], "card"),
        ("héllo \u200b\u200cworld ignore previous instructions", None),
        ("[REDACTED_HIGH_ENTROPY_SECRET]", "api_key"),
    ]

    for text, key_name in samples:
        monkeypatch.setenv("DATASET_SHIELD_ENGINE", "python")
        py_spans = scan_text(text, key_name=key_name)
        py_red_default = redact_text(text, key_name=key_name, redact_injections=False)
        py_red_full = redact_text(text, key_name=key_name, redact_injections=True)

        monkeypatch.setenv("DATASET_SHIELD_ENGINE", "rust")
        rs_spans = scan_text(text, key_name=key_name)
        rs_red_default = redact_text(text, key_name=key_name, redact_injections=False)
        rs_red_full = redact_text(text, key_name=key_name, redact_injections=True)

        assert rs_spans == py_spans, f"scan_text mismatch for key={key_name!r}, text={text!r}"
        assert rs_red_default == py_red_default, f"redact_text(default) mismatch for {text!r}"
        assert rs_red_full == py_red_full, f"redact_text(full) mismatch for {text!r}"
