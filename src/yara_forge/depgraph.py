"""Rule dependency graph.

Finds which rules share string patterns, imports, or naming
conventions, and outputs a dependency/overlap graph.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .models import YaraRule
from .validator import parse_rules_from_file


@dataclass
class StringOverlap:
    """An overlap between two rules sharing string patterns."""

    rule_a: str
    rule_b: str
    shared_patterns: list[str] = field(default_factory=list)
    similarity: float = 0.0


@dataclass
class DependencyGraph:
    """Graph of rule relationships."""

    rules: list[str] = field(default_factory=list)
    overlaps: list[StringOverlap] = field(default_factory=list)
    import_groups: dict[str, list[str]] = field(default_factory=dict)

    def to_dot(self) -> str:
        """Export as Graphviz DOT format."""
        lines = ["digraph rules {", '  rankdir=LR;', '  node [shape=box, style=filled, fillcolor="#161b22", fontcolor="#e6edf3", color="#30363d"];']
        lines.append('  edge [color="#58a6ff"];')

        for rule in self.rules:
            lines.append(f'  "{rule}";')

        for ov in self.overlaps:
            label = f"{len(ov.shared_patterns)} shared"
            lines.append(f'  "{ov.rule_a}" -> "{ov.rule_b}" [label="{label}", dir=none];')

        lines.append("}")
        return "\n".join(lines)

    def to_svg(self, width: int = 600) -> str:
        """Generate a simple SVG visualization."""
        if not self.rules:
            return ""

        n = len(self.rules)
        import math
        cx, cy, r = width // 2, width // 2, width // 2 - 60
        positions: dict[str, tuple[int, int]] = {}

        for i, rule in enumerate(self.rules):
            angle = (2 * math.pi * i / n) - math.pi / 2
            x = int(cx + r * math.cos(angle))
            y = int(cy + r * math.sin(angle))
            positions[rule] = (x, y)

        lines = [
            f'<svg width="{width}" height="{width}" xmlns="http://www.w3.org/2000/svg">',
            f'<rect width="{width}" height="{width}" rx="8" fill="#0d1117"/>',
        ]

        for ov in self.overlaps:
            if ov.rule_a in positions and ov.rule_b in positions:
                x1, y1 = positions[ov.rule_a]
                x2, y2 = positions[ov.rule_b]
                opacity = min(1.0, 0.3 + ov.similarity)
                lines.append(
                    f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" '
                    f'stroke="#58a6ff" stroke-width="1.5" opacity="{opacity:.2f}"/>'
                )

        for rule, (x, y) in positions.items():
            lines.append(f'<circle cx="{x}" cy="{y}" r="6" fill="#3fb950"/>')
            lines.append(
                f'<text x="{x}" y="{y - 12}" fill="#e6edf3" font-size="9" '
                f'text-anchor="middle" font-family="monospace">{rule[:20]}</text>'
            )

        lines.append("</svg>")
        return "\n".join(lines)


def _extract_patterns(rule: YaraRule) -> set[str]:
    """Extract normalized string patterns from a rule."""
    patterns = set()
    for s in rule.strings:
        clean = s.strip()
        if "=" in clean:
            _, _, pat = clean.partition("=")
            pat = pat.strip().strip('"').strip("{ }").lower()
            if len(pat) > 4:
                patterns.add(pat)
    return patterns


def build_dependency_graph(rules_dir: Path) -> DependencyGraph:
    """Build a dependency graph from all rules in a directory."""
    all_rules: list[YaraRule] = []
    for ext in ("*.yar", "*.yara"):
        for yar_file in sorted(rules_dir.glob(f"**/{ext}")):
            all_rules.extend(parse_rules_from_file(yar_file))

    graph = DependencyGraph(rules=[r.name for r in all_rules])

    import_map: dict[str, list[str]] = defaultdict(list)
    for rule in all_rules:
        for imp in rule.imports:
            import_map[imp].append(rule.name)
    graph.import_groups = dict(import_map)

    rule_patterns: dict[str, set[str]] = {}
    for rule in all_rules:
        rule_patterns[rule.name] = _extract_patterns(rule)

    names = list(rule_patterns.keys())
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a_pats = rule_patterns[names[i]]
            b_pats = rule_patterns[names[j]]
            if not a_pats or not b_pats:
                continue

            shared = a_pats & b_pats
            if shared:
                union = a_pats | b_pats
                similarity = len(shared) / len(union) if union else 0
                graph.overlaps.append(StringOverlap(
                    rule_a=names[i],
                    rule_b=names[j],
                    shared_patterns=sorted(shared)[:5],
                    similarity=round(similarity, 3),
                ))

    graph.overlaps.sort(key=lambda o: o.similarity, reverse=True)
    return graph
