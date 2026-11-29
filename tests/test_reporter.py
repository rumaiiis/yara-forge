"""Tests for HTML report generation."""

import tempfile
from pathlib import Path

from yara_forge.models import GeneratedRule, QualityScore, ValidationResult, YaraRule
from yara_forge.reporter import generate_html_report, write_report


def test_html_report_basic():
    html = generate_html_report()
    assert "<html" in html
    assert "yara-forge Report" in html


def test_html_report_with_validation():
    results = [
        ValidationResult(rule_name="good_rule", valid=True),
        ValidationResult(rule_name="bad_rule", valid=False, errors=["Missing condition"]),
    ]
    html = generate_html_report(validation_results=results)
    assert "good_rule" in html
    assert "bad_rule" in html
    assert "PASS" in html
    assert "FAIL" in html


def test_html_report_with_quality():
    scores = [
        QualityScore(
            rule_name="test_rule",
            score=75,
            breakdown={"meta": 10, "strings": 20},
            recommendations=["Add tags"],
        ),
    ]
    html = generate_html_report(quality_scores=scores)
    assert "test_rule" in html
    assert "75" in html


def test_html_report_with_generated():
    rules = [
        GeneratedRule(
            rule=YaraRule(name="autogen_test", raw_text="rule autogen_test {}", strings=["$s1 = \"test\""]),
            source_file="sample.bin",
            confidence="high",
        ),
    ]
    html = generate_html_report(generated_rules=rules)
    assert "autogen_test" in html
    assert "high" in html


def test_html_escapes_special_chars():
    results = [
        ValidationResult(rule_name="rule<script>", valid=False, errors=["<bad>"]),
    ]
    html = generate_html_report(validation_results=results)
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_write_report_creates_file():
    with tempfile.TemporaryDirectory() as tmpdir:
        path = write_report(
            Path(tmpdir),
            validation_results=[ValidationResult(rule_name="test", valid=True)],
        )
        assert path.exists()
        assert path.name == "yara-forge-report.html"
        content = path.read_text()
        assert "test" in content
