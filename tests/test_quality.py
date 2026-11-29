"""Tests for YARA rule quality scoring."""

from yara_forge.quality import score_rule, score_file
from yara_forge.validator import parse_rules_from_text


def _make_rule(text: str):
    rules = parse_rules_from_text(text)
    assert len(rules) >= 1
    return rules[0]


def test_high_quality_rule_scores_well():
    rule = _make_rule('''
rule good_rule : malware {
    meta:
        author = "Test"
        description = "Well-written rule"
        date = "2026-01-01"
        reference = "https://example.test"
        sha256 = "abc123"
    strings:
        $s1 = "VirtualAlloc"
        $s2 = "CreateRemoteThread"
        $s3 = "WriteProcessMemory"
        $s4 = "cmd.exe"
        $s5 = "mimikatz"
    condition:
        3 of them and filesize < 5MB
}
''')
    score = score_rule(rule)
    assert score.score >= 70


def test_minimal_rule_scores_low():
    rule = _make_rule('''
rule bad_rule {
    condition:
        true
}
''')
    score = score_rule(rule)
    assert score.score < 30
    assert any("true" in r.lower() for r in score.recommendations)


def test_no_meta_penalised():
    rule = _make_rule('''
rule no_meta {
    strings:
        $a = "test"
    condition:
        $a
}
''')
    score = score_rule(rule)
    assert score.breakdown.get("meta", 0) < 0


def test_single_string_penalised():
    rule = _make_rule('''
rule single {
    meta:
        author = "Test"
    strings:
        $a = "only_one"
    condition:
        $a
}
''')
    score = score_rule(rule)
    assert score.breakdown.get("string_count", 0) < 5


def test_tags_add_points():
    rule_with = _make_rule('''
rule tagged : malware {
    meta:
        author = "Test"
    strings:
        $a = "test1"
        $b = "test2"
        $c = "test3"
    condition:
        2 of them
}
''')
    rule_without = _make_rule('''
rule untagged {
    meta:
        author = "Test"
    strings:
        $a = "test1"
        $b = "test2"
        $c = "test3"
    condition:
        2 of them
}
''')
    score_with = score_rule(rule_with)
    score_without = score_rule(rule_without)
    assert score_with.score > score_without.score


def test_webshell_rule_quality(webshell_rule):
    scores = score_file(webshell_rule)
    assert len(scores) >= 1
    assert scores[0].score >= 50


def test_ransomware_rule_quality(ransomware_rule):
    scores = score_file(ransomware_rule)
    assert len(scores) >= 1
    assert scores[0].score >= 50


def test_packer_rules_quality(packer_rule):
    scores = score_file(packer_rule)
    assert len(scores) >= 1
    for s in scores:
        assert s.score >= 30


def test_quality_has_recommendations():
    rule = _make_rule('''
rule needs_work {
    strings:
        $a = "x"
    condition:
        $a
}
''')
    score = score_rule(rule)
    assert len(score.recommendations) > 0


def test_score_capped_at_100():
    rule = _make_rule('''
rule perfect : malware trojan {
    meta:
        author = "Expert"
        description = "Comprehensive rule"
        date = "2026-01-01"
        reference = "https://example.test"
        sha256 = "deadbeef"
    strings:
        $s1 = "VirtualAlloc"
        $s2 = "CreateRemoteThread"
        $s3 = "WriteProcessMemory"
        $s4 = "NtCreateThreadEx"
        $s5 = "OpenProcess"
    condition:
        3 of them and filesize < 10MB
}
''')
    score = score_rule(rule)
    assert 0 <= score.score <= 100
