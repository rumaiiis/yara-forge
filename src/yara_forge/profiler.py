"""Rule performance profiling.

Times each rule's scan speed against sample files to identify
slow rules that might cause scanning bottlenecks in production.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .models import YaraRule
from .validator import parse_rules_from_file


@dataclass
class RuleProfile:
    """Performance profile for a single YARA rule."""

    rule_name: str
    file_path: str
    scan_time_ms: float
    string_count: int
    condition_complexity: int
    has_regex: bool = False
    has_wildcard: bool = False
    rating: str = "fast"


@dataclass
class ProfileReport:
    """Profiling results for a set of rules."""

    profiles: list[RuleProfile] = field(default_factory=list)
    total_scan_time_ms: float = 0.0
    sample_count: int = 0

    @property
    def slowest(self) -> Optional[RuleProfile]:
        return max(self.profiles, key=lambda p: p.scan_time_ms) if self.profiles else None


def _estimate_complexity(rule: YaraRule) -> int:
    """Estimate condition complexity as a rough score."""
    cond = rule.condition.lower() if rule.condition else ""
    score = 1
    score += cond.count(" and ")
    score += cond.count(" or ") * 2
    score += cond.count("for ") * 3
    score += cond.count("of them")
    if ".*" in rule.raw_text:
        score += 5
    return score


def _has_regex_strings(rule: YaraRule) -> bool:
    """Check if rule uses regex string definitions."""
    return any(s.strip().startswith("$") and "/" in s for s in rule.strings)


def _has_wildcards(rule: YaraRule) -> bool:
    """Check for wildcard jumps in hex strings."""
    return any("[" in s and "]" in s for s in rule.strings)


def profile_rule(rule: YaraRule, sample_data: bytes) -> RuleProfile:
    """Profile a single rule's performance characteristics.

    Uses a lightweight regex-based scan for profiling since we
    don't require yara-python for this analysis.
    """
    import re

    start = time.perf_counter()

    for string_def in rule.strings:
        clean = string_def.strip()
        if "=" in clean:
            _, _, pattern = clean.partition("=")
            pattern = pattern.strip().strip('"')
            if pattern and len(pattern) > 2:
                try:
                    re.search(re.escape(pattern).encode(), sample_data)
                except (re.error, ValueError):
                    pass

    elapsed = (time.perf_counter() - start) * 1000

    complexity = _estimate_complexity(rule)
    has_regex = _has_regex_strings(rule)
    has_wc = _has_wildcards(rule)

    if elapsed > 100 or complexity > 10:
        rating = "slow"
    elif elapsed > 20 or complexity > 5:
        rating = "moderate"
    else:
        rating = "fast"

    return RuleProfile(
        rule_name=rule.name,
        file_path="",
        scan_time_ms=round(elapsed, 2),
        string_count=len(rule.strings),
        condition_complexity=complexity,
        has_regex=has_regex,
        has_wildcard=has_wc,
        rating=rating,
    )


def profile_directory(
    rules_dir: Path,
    sample_path: Optional[Path] = None,
) -> ProfileReport:
    """Profile all rules in a directory against a sample file."""
    sample_data = b"\x00" * 65536
    if sample_path and sample_path.is_file():
        sample_data = sample_path.read_bytes()[:1_000_000]

    profiles = []
    for ext in ("*.yar", "*.yara"):
        for yar_file in sorted(rules_dir.glob(f"**/{ext}")):
            rules = parse_rules_from_file(yar_file)
            for rule in rules:
                profile = profile_rule(rule, sample_data)
                profile.file_path = str(yar_file)
                profiles.append(profile)

    total_ms = sum(p.scan_time_ms for p in profiles)
    return ProfileReport(
        profiles=sorted(profiles, key=lambda p: p.scan_time_ms, reverse=True),
        total_scan_time_ms=round(total_ms, 2),
        sample_count=1 if sample_path else 0,
    )
