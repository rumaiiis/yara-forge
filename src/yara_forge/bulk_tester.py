"""Bulk YARA rule testing against sample directories with match matrix reporting."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .models import ScanMatch


@dataclass
class BulkTestResult:
    rule_name: str
    total_samples: int
    matches: int
    match_rate: float
    avg_match_time_ms: float
    sample_matches: list[str] = field(default_factory=list)


@dataclass
class BulkTestReport:
    rules_tested: int
    samples_tested: int
    total_matches: int
    results: list[BulkTestResult]
    matrix: dict[str, dict[str, bool]] = field(default_factory=dict)


def run_bulk_test(
    rules_dir: Path,
    samples_dir: Path,
    timeout: int = 60,
) -> BulkTestReport:
    from .scanner import is_available, scan_file_with_rules

    if not is_available():
        return BulkTestReport(
            rules_tested=0, samples_tested=0, total_matches=0,
            results=[BulkTestResult("N/A", 0, 0, 0.0, 0.0, ["yara-python not installed"])],
        )

    rule_files = sorted(
        list(rules_dir.glob("**/*.yar")) + list(rules_dir.glob("**/*.yara"))
    )
    sample_files = sorted([
        f for f in samples_dir.iterdir()
        if f.is_file() and f.suffix not in (".md", ".txt", ".yml", ".yaml")
    ])

    if not rule_files or not sample_files:
        return BulkTestReport(
            rules_tested=len(rule_files),
            samples_tested=len(sample_files),
            total_matches=0,
            results=[],
        )

    results: dict[str, BulkTestResult] = {}
    matrix: dict[str, dict[str, bool]] = {}

    for rule_file in rule_files:
        rule_name = rule_file.stem
        match_times: list[float] = []
        matched_samples: list[str] = []
        matrix[rule_name] = {}

        for sample in sample_files:
            start = time.monotonic()
            try:
                matches = scan_file_with_rules(rule_file, sample, timeout=timeout)
            except Exception:
                matches = []
            elapsed = (time.monotonic() - start) * 1000

            match_times.append(elapsed)
            hit = len(matches) > 0
            matrix[rule_name][sample.name] = hit
            if hit:
                matched_samples.append(sample.name)

        total = len(sample_files)
        match_count = len(matched_samples)
        avg_time = sum(match_times) / max(len(match_times), 1)

        results[rule_name] = BulkTestResult(
            rule_name=rule_name,
            total_samples=total,
            matches=match_count,
            match_rate=match_count / max(total, 1),
            avg_match_time_ms=avg_time,
            sample_matches=matched_samples,
        )

    total_matches = sum(r.matches for r in results.values())

    return BulkTestReport(
        rules_tested=len(rule_files),
        samples_tested=len(sample_files),
        total_matches=total_matches,
        results=sorted(results.values(), key=lambda r: r.match_rate, reverse=True),
        matrix=matrix,
    )


def print_bulk_report(report: BulkTestReport) -> None:
    print("=" * 70)
    print("  BULK YARA RULE TEST REPORT")
    print("=" * 70)
    print(f"  Rules tested:   {report.rules_tested}")
    print(f"  Samples tested: {report.samples_tested}")
    print(f"  Total matches:  {report.total_matches}")
    print()

    print(f"  {'Rule':<35} {'Matches':>8} {'Rate':>8} {'Avg ms':>8}")
    print("  " + "-" * 60)

    for r in report.results:
        print(
            f"  {r.rule_name[:35]:<35} {r.matches:>8} "
            f"{r.match_rate:>7.0%} {r.avg_match_time_ms:>7.1f}"
        )

    no_match = [r for r in report.results if r.matches == 0]
    if no_match:
        print(f"\n  Rules with zero matches: {len(no_match)}")
        for r in no_match:
            print(f"    - {r.rule_name}")

    print("=" * 70)
