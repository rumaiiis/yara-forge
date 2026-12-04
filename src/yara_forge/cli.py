"""Command-line interface for yara-forge."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__


def main(argv: list[str] | None = None) -> int:
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="yara-forge",
        description="YARA rule development workbench",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  # Validate all YARA rules in a directory
  yara-forge validate ./rules/

  # Validate a single rule file
  yara-forge validate ./rules/trojan_loader.yar

  # Scan a suspicious file against your rule set
  yara-forge scan ./rules/ ./quarantine/sample_198.bin

  # Scan a directory of samples with a 120-second timeout
  yara-forge scan ./rules/ ./malware-zoo/ --timeout 120

  # Auto-generate a YARA rule from a malware sample
  yara-forge generate ./samples/dropper.bin -o ./rules/dropper_gen.yar

  # Generate with tuned string extraction parameters
  yara-forge generate ./samples/packed.bin --max-strings 20 --min-string-len 8

  # Extract and review suspicious strings from a binary
  yara-forge strings ./samples/unknown.bin --suspicious-only

  # Extract all strings with a minimum length of 10
  yara-forge strings ./samples/beacon.bin --min-length 10

  # Score rule quality across a rule repository
  yara-forge quality ./rules/

  # Generate a full HTML report with validation, scoring, and auto-generation
  yara-forge report --rules ./rules/ --samples ./samples/ -o ./reports
""",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    p_validate = subparsers.add_parser("validate", help="Validate YARA rule syntax")
    p_validate.add_argument("path", type=Path, help="YARA rule file or directory")

    p_scan = subparsers.add_parser("scan", help="Scan files with YARA rules")
    p_scan.add_argument("rules", type=Path, help="YARA rules file or directory")
    p_scan.add_argument("target", type=Path, help="Target file or directory to scan")
    p_scan.add_argument("--timeout", type=int, default=60, help="Timeout per file in seconds")

    p_generate = subparsers.add_parser("generate", help="Auto-generate YARA rule from sample")
    p_generate.add_argument("path", type=Path, help="Sample file path")
    p_generate.add_argument("--max-strings", type=int, default=15, help="Max strings in rule")
    p_generate.add_argument("--min-string-len", type=int, default=6, help="Min string length")
    p_generate.add_argument("-o", "--output", type=Path, help="Output file for generated rule")

    p_strings = subparsers.add_parser("strings", help="Extract strings from file")
    p_strings.add_argument("path", type=Path, help="File to analyse")
    p_strings.add_argument("--min-length", type=int, default=6, help="Min string length")
    p_strings.add_argument("--suspicious-only", action="store_true", help="Show only suspicious strings")

    p_quality = subparsers.add_parser("quality", help="Score YARA rule quality")
    p_quality.add_argument("path", type=Path, help="YARA rule file or directory")

    p_report = subparsers.add_parser("report", help="Generate HTML report")
    p_report.add_argument("-o", "--output", type=Path, default=Path("output"), help="Output directory")
    p_report.add_argument("--rules", type=Path, help="YARA rules to validate and score")
    p_report.add_argument("--samples", type=Path, help="Samples directory to generate rules from")

    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")

    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 1

    if args.command == "validate":
        return _cmd_validate(args)
    elif args.command == "scan":
        return _cmd_scan(args)
    elif args.command == "generate":
        return _cmd_generate(args)
    elif args.command == "strings":
        return _cmd_strings(args)
    elif args.command == "quality":
        return _cmd_quality(args)
    elif args.command == "report":
        return _cmd_report(args)

    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    from .validator import validate_directory, validate_file

    path = args.path
    if path.is_dir():
        results = validate_directory(path)
    elif path.is_file():
        results = validate_file(path)
    else:
        print(f"Path not found: {path}", file=sys.stderr)
        return 1

    for r in results:
        status = "PASS" if r.valid else "FAIL"
        print(f"[{status}] {r.rule_name}")
        for e in r.errors:
            print(f"  ERROR: {e}")
        for w in r.warnings:
            print(f"  WARNING: {w}")

    failed = sum(1 for r in results if not r.valid)
    print(f"\n{len(results)} rules checked, {failed} failed")
    return 1 if failed else 0


def _cmd_scan(args: argparse.Namespace) -> int:
    from .scanner import is_available, scan_directory, scan_file

    if not is_available():
        print("yara-python is not installed. Install with: pip install yara-python", file=sys.stderr)
        return 1

    target = args.target
    if target.is_dir():
        matches = scan_directory(args.rules, target, timeout=args.timeout)
    elif target.is_file():
        matches = scan_file(args.rules, target, timeout=args.timeout)
    else:
        print(f"Target not found: {target}", file=sys.stderr)
        return 1

    if matches:
        for m in matches:
            print(f"[MATCH] {m.rule_name} -> {m.file_path}")
            for offset, identifier, data in m.matched_strings[:5]:
                print(f"  0x{offset:08x} {identifier}: {data!r}")
        print(f"\n{len(matches)} match(es) found")
    else:
        print("No matches found")
    return 0


def _cmd_generate(args: argparse.Namespace) -> int:
    from .generator import generate_rule

    result = generate_rule(
        args.path,
        max_strings=args.max_strings,
        min_string_length=args.min_string_len,
    )
    if result is None:
        print("Could not generate a rule (not enough strings found)", file=sys.stderr)
        return 1

    print(f"Generated rule: {result.rule.name} (confidence: {result.confidence})")
    print(f"Strings: {len(result.rule.strings)}")
    print()
    print(result.rule.raw_text)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(result.rule.raw_text, encoding="utf-8")
        print(f"\nSaved to: {args.output}")

    return 0


def _cmd_strings(args: argparse.Namespace) -> int:
    from .string_extractor import extract_strings

    if not args.path.is_file():
        print(f"File not found: {args.path}", file=sys.stderr)
        return 1

    strings = extract_strings(args.path, min_length=args.min_length)
    if args.suspicious_only:
        strings = [s for s in strings if s.is_suspicious]

    for s in strings:
        flag = "[!]" if s.is_suspicious else "[ ]"
        reason = f" ({s.reason})" if s.reason else ""
        print(f"{flag} 0x{s.offset:08x} [{s.string_type:5s}] {s.value!r}{reason}")

    suspicious_count = sum(1 for s in strings if s.is_suspicious)
    print(f"\n{len(strings)} strings extracted, {suspicious_count} suspicious")
    return 0


def _cmd_quality(args: argparse.Namespace) -> int:
    from .quality import score_file

    path = args.path
    if path.is_dir():
        scores: list = []
        for yar in sorted(path.glob("**/*.yar")):
            scores.extend(score_file(yar))
        for yar in sorted(path.glob("**/*.yara")):
            scores.extend(score_file(yar))
    elif path.is_file():
        scores = score_file(path)
    else:
        print(f"Path not found: {path}", file=sys.stderr)
        return 1

    for q in scores:
        grade = "A" if q.score >= 80 else "B" if q.score >= 60 else "C" if q.score >= 40 else "D"
        print(f"[{grade}] {q.rule_name}: {q.score}/100")
        for rec in q.recommendations[:3]:
            print(f"  - {rec}")

    if scores:
        avg = sum(q.score for q in scores) // len(scores)
        print(f"\n{len(scores)} rules scored, average: {avg}/100")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    from .quality import score_file
    from .reporter import write_report
    from .validator import validate_directory, validate_file

    validation_results = None
    quality_scores = None

    if args.rules:
        if args.rules.is_dir():
            validation_results = validate_directory(args.rules)
            quality_scores = []
            for yar in sorted(args.rules.glob("**/*.yar")):
                quality_scores.extend(score_file(yar))
            for yar in sorted(args.rules.glob("**/*.yara")):
                quality_scores.extend(score_file(yar))
        elif args.rules.is_file():
            validation_results = validate_file(args.rules)
            quality_scores = score_file(args.rules)

    generated_rules = None
    if args.samples:
        from .generator import generate_rule

        generated_rules = []
        if args.samples.is_dir():
            for f in sorted(args.samples.iterdir()):
                if f.is_file() and f.suffix not in (".md", ".txt"):
                    result = generate_rule(f)
                    if result:
                        generated_rules.append(result)
        elif args.samples.is_file():
            result = generate_rule(args.samples)
            if result:
                generated_rules.append(result)

    report_path = write_report(
        args.output,
        validation_results=validation_results,
        quality_scores=quality_scores,
        generated_rules=generated_rules,
    )
    print(f"Report written to: {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
