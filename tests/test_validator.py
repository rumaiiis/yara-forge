"""Tests for YARA rule validation."""

from yara_forge.validator import parse_rules_from_text, validate_rule, validate_file


def test_valid_rule_passes():
    text = '''
rule test_rule {
    strings:
        $a = "hello"
    condition:
        $a
}
'''
    rules = parse_rules_from_text(text)
    assert len(rules) == 1
    result = validate_rule(rules[0])
    assert result.valid
    assert not result.errors


def test_missing_condition_fails():
    text = '''
rule bad_rule {
    strings:
        $a = "hello"
}
'''
    rules = parse_rules_from_text(text)
    assert len(rules) == 1
    result = validate_rule(rules[0])
    assert not result.valid
    assert any("condition" in e.lower() for e in result.errors)


def test_unclosed_braces_fails():
    text = '''
rule unclosed {
    strings:
        $a = "hello"
    condition:
        $a
'''
    rules = parse_rules_from_text(text)
    if rules:
        result = validate_rule(rules[0])
        assert not result.valid


def test_undefined_string_reference():
    text = '''
rule bad_ref {
    strings:
        $a = "hello"
    condition:
        $a and $b
}
'''
    rules = parse_rules_from_text(text)
    assert len(rules) == 1
    result = validate_rule(rules[0])
    assert not result.valid
    assert any("$b" in e for e in result.errors)


def test_rule_with_tags():
    text = '''
rule tagged_rule : malware trojan {
    strings:
        $s = "test"
    condition:
        $s
}
'''
    rules = parse_rules_from_text(text)
    assert len(rules) == 1
    assert "malware" in rules[0].tags
    assert "trojan" in rules[0].tags


def test_rule_with_meta():
    text = '''
rule meta_rule {
    meta:
        author = "Test Author"
        description = "Test rule"
    strings:
        $s = "test"
    condition:
        $s
}
'''
    rules = parse_rules_from_text(text)
    assert len(rules) == 1
    assert rules[0].meta.get("author") == "Test Author"


def test_validate_example_webshell(webshell_rule):
    results = validate_file(webshell_rule)
    assert len(results) >= 1
    assert all(r.valid for r in results)


def test_validate_example_packer(packer_rule):
    results = validate_file(packer_rule)
    assert len(results) >= 1
    assert all(r.valid for r in results)


def test_validate_example_ransomware(ransomware_rule):
    results = validate_file(ransomware_rule)
    assert len(results) >= 1
    assert all(r.valid for r in results)


def test_multiple_rules_in_file():
    text = '''
rule first {
    strings:
        $a = "one"
    condition:
        $a
}
rule second {
    strings:
        $b = "two"
    condition:
        $b
}
'''
    rules = parse_rules_from_text(text)
    assert len(rules) == 2
    assert rules[0].name == "first"
    assert rules[1].name == "second"


def test_no_strings_warning():
    text = '''
rule no_strings {
    condition:
        filesize > 0
}
'''
    rules = parse_rules_from_text(text)
    assert len(rules) == 1
    result = validate_rule(rules[0])
    assert result.valid  # still valid, just warning-worthy


def test_hex_string_valid():
    text = '''
rule hex_rule {
    strings:
        $h = { 4D 5A 90 00 }
    condition:
        $h
}
'''
    rules = parse_rules_from_text(text)
    assert len(rules) == 1
    result = validate_rule(rules[0])
    assert result.valid
