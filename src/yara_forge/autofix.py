"""Auto-fix common YARA rule issues.

Handles missing metadata fields, duplicate string identifiers,
and other mechanical problems that can be fixed without changing
the rule's detection logic.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


@dataclass
class FixResult:
    """Result of auto-fixing a rule file."""

    file_path: str
    fixes_applied: list[str] = field(default_factory=list)
    original_text: str = ""
    fixed_text: str = ""

    @property
    def changed(self) -> bool:
        return self.original_text != self.fixed_text


def _add_missing_meta(rule_text: str, author: str = "unknown") -> tuple[str, list[str]]:
    """Add missing metadata fields to a rule."""
    fixes = []
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    meta_match = re.search(r"(meta\s*:\s*\n)(.*?)(?=strings\s*:|condition\s*:)", rule_text, re.DOTALL)
    if not meta_match:
        condition_match = re.search(r"({\s*\n)", rule_text)
        if condition_match:
            meta_block = f"  meta:\n    author = \"{author}\"\n    date = \"{today}\"\n    description = \"\"\n\n"
            rule_text = rule_text[:condition_match.end()] + meta_block + rule_text[condition_match.end():]
            fixes.append("added meta section with author, date, description")
        return rule_text, fixes

    meta_content = meta_match.group(2)

    additions = []
    if "author" not in meta_content.lower():
        additions.append(f'    author = "{author}"')
        fixes.append("added missing author field")
    if "date" not in meta_content.lower():
        additions.append(f'    date = "{today}"')
        fixes.append("added missing date field")
    if "description" not in meta_content.lower():
        additions.append('    description = ""')
        fixes.append("added missing description field")

    if additions:
        insert_point = meta_match.end(1)
        addition_text = "\n".join(additions) + "\n"
        rule_text = rule_text[:insert_point] + addition_text + rule_text[insert_point:]

    return rule_text, fixes


def _fix_duplicate_strings(rule_text: str) -> tuple[str, list[str]]:
    """Rename duplicate string identifiers."""
    fixes = []
    string_names = re.findall(r"(\$\w+)\s*=", rule_text)
    seen: dict[str, int] = {}
    renames: dict[str, str] = {}

    for name in string_names:
        if name in seen:
            seen[name] += 1
            new_name = f"{name}_{seen[name]}"
            renames[name] = new_name
        else:
            seen[name] = 1

    for old, new in renames.items():
        rule_text = rule_text.replace(f"{old} =", f"{new} =", 1)
        fixes.append(f"renamed duplicate string {old} to {new}")

    return rule_text, fixes


def _fix_trailing_whitespace(text: str) -> tuple[str, list[str]]:
    """Remove trailing whitespace from lines."""
    lines = text.split("\n")
    cleaned = [line.rstrip() for line in lines]
    if lines != cleaned:
        return "\n".join(cleaned), ["removed trailing whitespace"]
    return text, []


def autofix_file(file_path: Path, author: str = "unknown") -> FixResult:
    """Apply all auto-fixes to a YARA rule file."""
    text = file_path.read_text(encoding="utf-8")
    result = FixResult(file_path=str(file_path), original_text=text)

    all_fixes = []

    text, fixes = _add_missing_meta(text, author=author)
    all_fixes.extend(fixes)

    text, fixes = _fix_duplicate_strings(text)
    all_fixes.extend(fixes)

    text, fixes = _fix_trailing_whitespace(text)
    all_fixes.extend(fixes)

    result.fixed_text = text
    result.fixes_applied = all_fixes
    return result


def autofix_directory(dir_path: Path, author: str = "unknown", write: bool = False) -> list[FixResult]:
    """Auto-fix all YARA files in a directory."""
    results = []
    for ext in ("*.yar", "*.yara"):
        for yar_file in sorted(dir_path.glob(f"**/{ext}")):
            result = autofix_file(yar_file, author=author)
            if write and result.changed:
                yar_file.write_text(result.fixed_text, encoding="utf-8")
            results.append(result)
    return results
