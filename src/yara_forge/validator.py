"""YARA rule syntax validation."""

from __future__ import annotations

import re
from pathlib import Path

from .models import ValidationResult, YaraRule

try:
    import yara

    HAS_YARA = True
except ImportError:
    HAS_YARA = False

_RULE_PATTERN = re.compile(
    r"(?:^|\n)\s*(?:(?:private|global)\s+)?rule\s+(\w+)"
    r"(?:\s*:\s*([\w\s]+))?"
    r"\s*\{",
    re.MULTILINE,
)

_IMPORT_PATTERN = re.compile(r'^\s*import\s+"(\w+)"', re.MULTILINE)

_STRING_DEF_PATTERN = re.compile(
    r'(\$\w+)\s*=\s*(?:"[^"]*"|{[^}]*}|/[^/]*/[a-z]*)',
    re.MULTILINE,
)

_HEX_PATTERN = re.compile(r"\{([^}]*)\}")

_CONDITION_PATTERN = re.compile(
    r"\bcondition\s*:\s*(.*?)(?=\n\s*\}|\Z)",
    re.DOTALL,
)


def parse_rule(text: str) -> YaraRule | None:
    """Parse a single YARA rule from text into a YaraRule object."""
    match = _RULE_PATTERN.search(text)
    if not match:
        return None

    name = match.group(1)
    tags = match.group(2).split() if match.group(2) else []
    imports = _IMPORT_PATTERN.findall(text)

    meta: dict[str, str] = {}
    meta_match = re.search(r"\bmeta\s*:(.*?)(?=\bstrings\s*:|\bcondition\s*:|\})", text, re.DOTALL)
    if meta_match:
        for line in meta_match.group(1).strip().splitlines():
            kv = line.strip()
            if "=" in kv:
                k, v = kv.split("=", 1)
                meta[k.strip()] = v.strip().strip('"')

    strings = [m.group(0) for m in _STRING_DEF_PATTERN.finditer(text)]

    condition = ""
    cond_match = _CONDITION_PATTERN.search(text)
    if cond_match:
        condition = cond_match.group(1).strip()

    return YaraRule(
        name=name,
        raw_text=text,
        meta=meta,
        strings=strings,
        condition=condition,
        tags=tags,
        imports=imports,
    )


def parse_rules_from_file(path: Path) -> list[YaraRule]:
    """Parse all YARA rules from a file."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return parse_rules_from_text(text)


def parse_rules_from_text(text: str) -> list[YaraRule]:
    """Parse all YARA rules from a text string."""
    rules: list[YaraRule] = []
    starts = [m.start() for m in _RULE_PATTERN.finditer(text)]
    for i, start in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else len(text)
        chunk = text[start:end]
        rule = parse_rule(chunk)
        if rule:
            rules.append(rule)
    if not starts:
        rule = parse_rule(text)
        if rule:
            rules.append(rule)
    return rules


def _check_braces(text: str) -> list[str]:
    """Check that braces are balanced."""
    errors: list[str] = []
    depth = 0
    for ch in text:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                errors.append("Unexpected closing brace")
                return errors
    if depth > 0:
        errors.append(f"Unclosed braces: {depth} opening brace(s) without matching close")
    return errors


def _check_hex_strings(text: str) -> list[str]:
    """Check hex string patterns for valid hex characters."""
    errors: list[str] = []
    for match in re.finditer(r"\$\w+\s*=\s*\{([^}]*)\}", text):
        hex_body = match.group(1).strip()
        cleaned = re.sub(r"[\s\[\]\(\)\|\-\?]", "", hex_body)
        if cleaned and not re.match(r"^[0-9a-fA-F]+$", cleaned):
            bad = re.findall(r"[^0-9a-fA-F]", cleaned)
            errors.append(f"Invalid hex characters in hex string: {''.join(set(bad))}")
    return errors


def _check_string_references(rule: YaraRule) -> list[str]:
    """Check that condition references only defined string identifiers."""
    errors: list[str] = []
    defined = set()
    for s in rule.strings:
        m = re.match(r"(\$\w+)", s)
        if m:
            defined.add(m.group(1))

    if not rule.condition:
        return errors

    referenced = set(re.findall(r"\$\w+\*?", rule.condition))
    for ref in referenced:
        if ref == "$*":
            continue
        if ref.endswith("*"):
            prefix = ref[:-1]
            if not any(d.startswith(prefix) for d in defined):
                errors.append(f"Condition references undefined string group: {ref}")
        elif ref not in defined:
            errors.append(f"Condition references undefined string: {ref}")
    return errors


def validate_rule(rule: YaraRule) -> ValidationResult:
    """Validate a parsed YARA rule."""
    errors: list[str] = []
    warnings: list[str] = []

    if not rule.name:
        errors.append("Rule has no name")

    if not rule.condition:
        errors.append("Rule has no condition section")

    errors.extend(_check_braces(rule.raw_text))
    errors.extend(_check_hex_strings(rule.raw_text))
    errors.extend(_check_string_references(rule))

    if not rule.meta:
        warnings.append("Rule has no meta section")
    if not rule.strings and rule.condition and rule.condition.strip() not in ("true", "false"):
        warnings.append("Rule has no strings section but condition is not trivial")

    if HAS_YARA and not errors:
        try:
            yara.compile(source=rule.raw_text)
        except yara.SyntaxError as exc:
            errors.append(f"yara-python compilation error: {exc}")
        except yara.Error as exc:
            errors.append(f"yara-python error: {exc}")

    return ValidationResult(
        rule_name=rule.name,
        valid=len(errors) == 0,
        errors=errors,
        warnings=warnings,
    )


def validate_file(path: Path) -> list[ValidationResult]:
    """Validate all rules in a YARA file."""
    rules = parse_rules_from_file(path)
    if not rules:
        return [
            ValidationResult(
                rule_name=path.name,
                valid=False,
                errors=["No valid YARA rules found in file"],
            )
        ]
    return [validate_rule(r) for r in rules]


def validate_directory(path: Path) -> list[ValidationResult]:
    """Validate all YARA files in a directory."""
    results: list[ValidationResult] = []
    for yar_file in sorted(path.glob("**/*.yar")):
        results.extend(validate_file(yar_file))
    for yar_file in sorted(path.glob("**/*.yara")):
        results.extend(validate_file(yar_file))
    return results
