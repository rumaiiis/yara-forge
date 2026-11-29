"""Tests for YARA rule generation."""

from yara_forge.generator import generate_rule


def test_generate_from_suspicious_bin(suspicious_bin):
    result = generate_rule(suspicious_bin)
    assert result is not None
    assert result.rule.name.startswith("autogen_")
    assert len(result.rule.strings) >= 2


def test_generated_rule_has_meta(suspicious_bin):
    result = generate_rule(suspicious_bin)
    assert result is not None
    assert "author" in result.rule.meta
    assert "sha256" in result.rule.meta
    assert "date" in result.rule.meta


def test_generated_rule_has_condition(suspicious_bin):
    result = generate_rule(suspicious_bin)
    assert result is not None
    assert result.rule.condition
    assert "of them" in result.rule.condition


def test_generated_rule_valid_syntax(suspicious_bin):
    result = generate_rule(suspicious_bin)
    assert result is not None
    text = result.rule.raw_text
    assert "rule " in text
    assert "strings:" in text
    assert "condition:" in text
    assert text.count("{") == text.count("}")


def test_confidence_level(suspicious_bin):
    result = generate_rule(suspicious_bin)
    assert result is not None
    assert result.confidence in ("high", "medium", "low")


def test_generate_respects_max_strings(suspicious_bin):
    result = generate_rule(suspicious_bin, max_strings=5)
    assert result is not None
    assert len(result.rule.strings) <= 5


def test_generate_from_clean_document(clean_document):
    result = generate_rule(clean_document, min_string_length=6)
    # May or may not generate a rule depending on string count
    if result is not None:
        assert result.confidence in ("low", "medium")


def test_generate_from_nonexistent():
    from pathlib import Path

    result = generate_rule(Path("/nonexistent/file.bin"))
    assert result is None


def test_generated_rule_raw_text_well_formed(suspicious_bin):
    result = generate_rule(suspicious_bin)
    assert result is not None
    lines = result.rule.raw_text.strip().splitlines()
    assert lines[0].startswith("rule ")
    assert lines[-1].strip() == "}"
