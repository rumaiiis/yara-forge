"""Tests for YARA rule auto-fix."""

import tempfile
from pathlib import Path

from yara_forge.autofix import (
    FixResult,
    _add_missing_meta,
    _fix_duplicate_strings,
    _fix_trailing_whitespace,
    autofix_directory,
    autofix_file,
)


RULE_NO_META = """rule test_rule {
  strings:
    $s1 = "malware"
  condition:
    $s1
}
"""

RULE_PARTIAL_META = """rule test_rule {
  meta:
    author = "analyst"
  strings:
    $s1 = "malware"
  condition:
    $s1
}
"""

RULE_DUPLICATE_STRINGS = """rule test_rule {
  meta:
    author = "analyst"
  strings:
    $s1 = "foo"
    $s1 = "bar"
  condition:
    any of them
}
"""

RULE_TRAILING_WS = "rule test {  \n  condition:  \n    true  \n}\n"


def test_add_missing_meta_inserts_section():
    result, fixes = _add_missing_meta(RULE_NO_META, author="tester")
    assert "meta:" in result
    assert any("meta section" in f for f in fixes)


def test_add_missing_meta_fills_gaps():
    result, fixes = _add_missing_meta(RULE_PARTIAL_META)
    assert "date" in result.lower()
    assert "description" in result.lower()
    assert any("date" in f for f in fixes)


def test_add_missing_meta_complete_no_changes():
    complete = """rule test {
  meta:
    author = "x"
    date = "2026-01-01"
    description = "test"
  strings:
    $s1 = "x"
  condition:
    $s1
}
"""
    _, fixes = _add_missing_meta(complete)
    assert fixes == []


def test_fix_duplicate_strings():
    result, fixes = _fix_duplicate_strings(RULE_DUPLICATE_STRINGS)
    assert "$s1_2 =" in result
    assert len(fixes) == 1


def test_fix_duplicate_strings_no_dupes():
    rule = '$a = "x"\n$b = "y"'
    result, fixes = _fix_duplicate_strings(rule)
    assert fixes == []


def test_fix_trailing_whitespace():
    result, fixes = _fix_trailing_whitespace(RULE_TRAILING_WS)
    assert "  \n" not in result
    assert len(fixes) == 1


def test_fix_trailing_whitespace_clean():
    clean = "rule test {\n  condition:\n    true\n}"
    result, fixes = _fix_trailing_whitespace(clean)
    assert fixes == []


def test_autofix_file(tmp_path):
    rule_file = tmp_path / "test.yar"
    rule_file.write_text(RULE_NO_META)
    result = autofix_file(rule_file, author="tester")
    assert result.changed
    assert len(result.fixes_applied) > 0
    assert "meta:" in result.fixed_text


def test_autofix_directory_processes_yar_files(tmp_path):
    (tmp_path / "good.yar").write_text(RULE_PARTIAL_META)
    (tmp_path / "bad.yar").write_text(RULE_NO_META)
    (tmp_path / "skip.txt").write_text("not a yara file")
    results = autofix_directory(tmp_path)
    assert len(results) == 2
    assert any(r.changed for r in results)


def test_autofix_directory_write_mode(tmp_path):
    rule_file = tmp_path / "fixme.yar"
    rule_file.write_text(RULE_NO_META)
    autofix_directory(tmp_path, write=True)
    updated = rule_file.read_text()
    assert "meta:" in updated
