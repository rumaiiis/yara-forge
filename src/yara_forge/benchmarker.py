"""YARA rule performance benchmarking -- measures scan throughput and resource usage."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class BenchmarkResult:
    rule_name: str
    file_path: str
    iterations: int
    avg_time_ms: float
    min_time_ms: float
    max_time_ms: float
    throughput_mb_s: float
    string_count: int
    condition_complexity: str


@dataclass
class BenchmarkReport:
    total_rules: int
    total_iterations: int
    file_size_bytes: int
    results: list[BenchmarkResult]

    @property
    def slowest(self) -> Optional[BenchmarkResult]:
        return max(self.results, key=lambda r: r.avg_time_ms) if self.results else None

    @property
    def fastest(self) -> Optional[BenchmarkResult]:
        return min(self.results, key=lambda r: r.avg_time_ms) if self.results else None


def _count_strings_in_rule(rule_path: Path) -> int:
    text = rule_path.read_text(encoding="utf-8", errors="ignore")
    count = 0
    in_strings = False
    for line in text.split("\n"):
        stripped = line.strip()
        if stripped == "strings:":
            in_strings = True
            continue
        if stripped == "condition:":
            in_strings = False
            continue
        if in_strings and stripped.startswith("$"):
            count += 1
    return count


def _assess_complexity(rule_path: Path) -> str:
    text = rule_path.read_text(encoding="utf-8", errors="ignore")
    in_condition = False
    condition_text = ""
    for line in text.split("\n"):
        stripped = line.strip()
        if stripped == "condition:":
            in_condition = True
            continue
        if in_condition:
            if stripped.startswith("}"):
                break
            condition_text += stripped + " "

    ops = condition_text.lower().count(" and ") + condition_text.lower().count(" or ")
    ops += condition_text.count("(")
    has_loop = "for " in condition_text.lower()
    has_at = " at " in condition_text.lower()

    if has_loop or ops > 5:
        return "high"
    elif ops > 2 or has_at:
        return "medium"
    return "low"


def benchmark_rules(
    rules_dir: Path,
    sample_path: Path,
    iterations: int = 10,
) -> BenchmarkReport:
    from .scanner import is_available, scan_file_with_rules

    if not is_available():
        return BenchmarkReport(
            total_rules=0, total_iterations=0,
            file_size_bytes=0, results=[],
        )

    rule_files = sorted(
        list(rules_dir.glob("**/*.yar")) + list(rules_dir.glob("**/*.yara"))
    )
    file_size = sample_path.stat().st_size if sample_path.exists() else 0

    results: list[BenchmarkResult] = []

    for rule_file in rule_files:
        times: list[float] = []
        for _ in range(iterations):
            start = time.monotonic()
            try:
                scan_file_with_rules(rule_file, sample_path, timeout=30)
            except Exception:
                pass
            elapsed = (time.monotonic() - start) * 1000
            times.append(elapsed)

        avg_ms = sum(times) / len(times)
        min_ms = min(times)
        max_ms = max(times)

        throughput = 0.0
        if avg_ms > 0 and file_size > 0:
            throughput = (file_size / (1024 * 1024)) / (avg_ms / 1000)

        results.append(BenchmarkResult(
            rule_name=rule_file.stem,
            file_path=str(rule_file),
            iterations=iterations,
            avg_time_ms=avg_ms,
            min_time_ms=min_ms,
            max_time_ms=max_ms,
            throughput_mb_s=throughput,
            string_count=_count_strings_in_rule(rule_file),
            condition_complexity=_assess_complexity(rule_file),
        ))

    results.sort(key=lambda r: r.avg_time_ms, reverse=True)

    return BenchmarkReport(
        total_rules=len(rule_files),
        total_iterations=iterations,
        file_size_bytes=file_size,
        results=results,
    )


def print_benchmark(report: BenchmarkReport) -> None:
    print("=" * 80)
    print("  YARA RULE PERFORMANCE BENCHMARK")
    print("=" * 80)
    print(f"  Rules: {report.total_rules} | Iterations: {report.total_iterations} | "
          f"File size: {report.file_size_bytes:,} bytes")
    print()

    print(
        f"  {'Rule':<30} {'Avg ms':>8} {'Min':>8} {'Max':>8} "
        f"{'MB/s':>8} {'Strs':>5} {'Cmplx':<8}"
    )
    print("  " + "-" * 72)

    for r in report.results:
        print(
            f"  {r.rule_name[:30]:<30} {r.avg_time_ms:>8.2f} {r.min_time_ms:>8.2f} "
            f"{r.max_time_ms:>8.2f} {r.throughput_mb_s:>8.1f} {r.string_count:>5} "
            f"{r.condition_complexity:<8}"
        )

    if report.slowest:
        print(f"\n  Slowest: {report.slowest.rule_name} ({report.slowest.avg_time_ms:.2f}ms)")
    if report.fastest:
        print(f"  Fastest: {report.fastest.rule_name} ({report.fastest.avg_time_ms:.2f}ms)")

    print("=" * 80)
