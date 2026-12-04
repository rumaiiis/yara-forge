"""Tests for YARA rule dependency graph."""

from yara_forge.depgraph import (
    DependencyGraph,
    StringOverlap,
    _extract_patterns,
)
from yara_forge.models import YaraRule


def _make_rule(name, strings=None, imports=None):
    return YaraRule(
        name=name,
        raw_text=f"rule {name} {{ }}",
        strings=strings or [],
        imports=imports or [],
    )


def test_extract_patterns_basic():
    rule = _make_rule("test", strings=['$s1 = "hello_world_test"'])
    patterns = _extract_patterns(rule)
    assert "hello_world_test" in patterns


def test_extract_patterns_ignores_short():
    rule = _make_rule("test", strings=['$s1 = "ab"'])
    patterns = _extract_patterns(rule)
    assert len(patterns) == 0


def test_extract_patterns_normalizes():
    rule = _make_rule("test", strings=['$s1 = "MalWare_Test"'])
    patterns = _extract_patterns(rule)
    assert "malware_test" in patterns


def test_string_overlap_dataclass():
    ov = StringOverlap(rule_a="r1", rule_b="r2", shared_patterns=["test"], similarity=0.5)
    assert ov.rule_a == "r1"
    assert ov.similarity == 0.5


def test_dependency_graph_to_dot():
    graph = DependencyGraph(
        rules=["rule_a", "rule_b"],
        overlaps=[StringOverlap(rule_a="rule_a", rule_b="rule_b", shared_patterns=["p"], similarity=0.5)],
    )
    dot = graph.to_dot()
    assert "digraph" in dot
    assert "rule_a" in dot
    assert "rule_b" in dot
    assert "1 shared" in dot


def test_dependency_graph_to_dot_empty():
    graph = DependencyGraph()
    dot = graph.to_dot()
    assert "digraph" in dot


def test_dependency_graph_to_svg():
    graph = DependencyGraph(
        rules=["alpha", "beta"],
        overlaps=[StringOverlap(rule_a="alpha", rule_b="beta", shared_patterns=["x"], similarity=0.3)],
    )
    svg = graph.to_svg()
    assert "<svg" in svg
    assert "alpha" in svg


def test_dependency_graph_to_svg_empty():
    graph = DependencyGraph()
    assert graph.to_svg() == ""


def test_dependency_graph_import_groups():
    graph = DependencyGraph(import_groups={"pe": ["rule_a", "rule_b"]})
    assert len(graph.import_groups["pe"]) == 2
