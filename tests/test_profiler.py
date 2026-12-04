"""Tests for YARA rule performance profiling."""

from yara_forge.models import YaraRule
from yara_forge.profiler import (
    ProfileReport,
    RuleProfile,
    _estimate_complexity,
    _has_regex_strings,
    _has_wildcards,
    profile_rule,
)


def _make_rule(name="test_rule", strings=None, condition="any of them", raw_text=""):
    return YaraRule(
        name=name,
        raw_text=raw_text or f"rule {name} {{ condition: {condition} }}",
        strings=strings or ['$s1 = "test_string"'],
        condition=condition,
    )


def test_estimate_complexity_simple():
    rule = _make_rule(condition="$s1")
    assert _estimate_complexity(rule) == 1


def test_estimate_complexity_and_or():
    rule = _make_rule(condition="$s1 and $s2 or $s3")
    score = _estimate_complexity(rule)
    assert score >= 3


def test_estimate_complexity_for_loop():
    rule = _make_rule(condition="for any of them : ( $ )")
    score = _estimate_complexity(rule)
    assert score >= 4


def test_estimate_complexity_regex_in_raw():
    rule = _make_rule(raw_text="rule x { strings: $r = /test.*pattern/ condition: $r }")
    score = _estimate_complexity(rule)
    assert score >= 6


def test_has_regex_strings_true():
    rule = _make_rule(strings=['$r = /pattern/'])
    assert _has_regex_strings(rule)


def test_has_regex_strings_false():
    rule = _make_rule(strings=['$s = "plain"'])
    assert not _has_regex_strings(rule)


def test_has_wildcards_true():
    rule = _make_rule(strings=['$h = { 4D 5A [0-4] 50 45 }'])
    assert _has_wildcards(rule)


def test_has_wildcards_false():
    rule = _make_rule(strings=['$s = "no wildcards"'])
    assert not _has_wildcards(rule)


def test_profile_rule_returns_profile():
    rule = _make_rule()
    sample = b"\x00" * 1024
    profile = profile_rule(rule, sample)
    assert isinstance(profile, RuleProfile)
    assert profile.rule_name == "test_rule"
    assert profile.scan_time_ms >= 0
    assert profile.rating in ("fast", "moderate", "slow")


def test_profile_rule_fast_rating():
    rule = _make_rule(strings=['$s = "simple"'], condition="$s")
    sample = b"\x00" * 256
    profile = profile_rule(rule, sample)
    assert profile.rating == "fast"


def test_profile_rule_string_count():
    rule = _make_rule(strings=['$a = "one"', '$b = "two"', '$c = "three"'])
    profile = profile_rule(rule, b"\x00" * 256)
    assert profile.string_count == 3
