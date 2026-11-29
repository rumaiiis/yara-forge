"""YARA rule quality scoring."""

from __future__ import annotations

import re
from pathlib import Path

from .models import QualityScore, YaraRule
from .validator import parse_rules_from_file, parse_rules_from_text


def score_rule(rule: YaraRule) -> QualityScore:
    """Score a YARA rule on a 0-100 quality scale."""
    breakdown: dict[str, int] = {}
    recommendations: list[str] = []
    total = 0

    if rule.meta:
        meta_score = 0
        if "author" in rule.meta:
            meta_score += 3
        else:
            recommendations.append("Add an 'author' field to meta")
        if "description" in rule.meta:
            meta_score += 3
        else:
            recommendations.append("Add a 'description' field to meta")
        if "date" in rule.meta:
            meta_score += 2
        else:
            recommendations.append("Add a 'date' field to meta")
        if any(k in rule.meta for k in ("reference", "ref", "url", "source")):
            meta_score += 2
        else:
            recommendations.append("Add a 'reference' field linking to source intelligence")
        breakdown["meta"] = meta_score
        total += meta_score
    else:
        breakdown["meta"] = -15
        total -= 15
        recommendations.append("Add a meta section with author, description, date, and reference")

    string_defs = rule.strings
    if string_defs:
        count = len(string_defs)
        if 3 <= count <= 20:
            breakdown["string_count"] = 10
            total += 10
        elif count > 20:
            breakdown["string_count"] = 5
            total += 5
            recommendations.append("Consider reducing string count below 20 for readability")
        elif count == 1:
            breakdown["string_count"] = -10
            total -= 10
            recommendations.append("Single-string rules are fragile; add more indicators")
        else:
            breakdown["string_count"] = 3
            total += 3

        has_meaningful = any(
            len(re.sub(r'^\$\w+\s*=\s*', '', s).strip().strip('"{}/ ')) > 4
            for s in string_defs
        )
        if has_meaningful:
            breakdown["string_quality"] = 20
            total += 20
        else:
            breakdown["string_quality"] = 5
            total += 5
            recommendations.append("Add longer, more specific string patterns")
    else:
        breakdown["string_count"] = 0
        breakdown["string_quality"] = 0

    cond = rule.condition.strip().lower() if rule.condition else ""
    if cond == "true":
        breakdown["condition"] = -20
        total -= 20
        recommendations.append("Condition 'true' matches everything; add meaningful constraints")
    elif cond == "false":
        breakdown["condition"] = 0
        recommendations.append("Condition 'false' never matches; likely a placeholder")
    elif not cond:
        breakdown["condition"] = 0
        recommendations.append("Rule has no condition")
    else:
        cond_score = 5
        if any(op in cond for op in (" and ", " or ", " not ")):
            cond_score += 5
        if re.search(r"\d+\s+of\s+them", cond):
            cond_score += 3
        if "filesize" in cond:
            cond_score += 2
        breakdown["condition"] = min(cond_score, 15)
        total += breakdown["condition"]

    if rule.tags:
        breakdown["tags"] = 5
        total += 5
    else:
        breakdown["tags"] = 0
        recommendations.append("Add tags for categorisation (e.g., malware, ransomware, webshell)")

    broad_patterns = ["any of them", "1 of them"]
    is_broad = any(bp in cond for bp in broad_patterns) and len(string_defs) <= 2
    if is_broad:
        breakdown["broadness"] = -10
        total -= 10
        recommendations.append("Rule is overly broad; require more strings or add constraints")
    else:
        breakdown["broadness"] = 15
        total += 15

    perf_score = 10
    if re.search(r"/.*\.\*.*\.\*/", rule.raw_text):
        perf_score -= 5
        recommendations.append("Avoid greedy .* in regex patterns for better scan performance")
    if "filesize" in cond:
        perf_score = min(perf_score + 2, 10)
    breakdown["performance"] = perf_score
    total += perf_score

    if any(k in rule.meta for k in ("hash", "sha256", "md5", "sha1")):
        breakdown["hash_reference"] = 5
        total += 5
    else:
        breakdown["hash_reference"] = 0

    final_score = max(0, min(100, total))
    return QualityScore(
        rule_name=rule.name,
        score=final_score,
        breakdown=breakdown,
        recommendations=recommendations,
    )


def score_file(path: Path) -> list[QualityScore]:
    """Score all rules in a YARA file."""
    rules = parse_rules_from_file(path)
    return [score_rule(r) for r in rules]


def score_text(text: str) -> list[QualityScore]:
    """Score all rules from a text string."""
    rules = parse_rules_from_text(text)
    return [score_rule(r) for r in rules]
