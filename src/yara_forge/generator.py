"""Auto-generate YARA rules from sample files."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path

from .models import ExtractedString, GeneratedRule, YaraRule
from .string_extractor import extract_strings

COMMON_STRINGS = {
    "kernel32.dll",
    "ntdll.dll",
    "user32.dll",
    "advapi32.dll",
    "msvcrt.dll",
    "ws2_32.dll",
    "This program",
    "cannot be run",
    "DOS mode",
    ".text",
    ".data",
    ".rdata",
    ".rsrc",
    ".reloc",
}


def _is_common(value: str) -> bool:
    """Check if a string is too common to be useful in a rule."""
    lower = value.lower()
    for common in COMMON_STRINGS:
        if lower == common.lower():
            return True
    if len(value) < 8 and not any(c.isdigit() for c in value):
        return True
    return False


def _escape_yara_string(value: str) -> str:
    """Escape a string for use in a YARA rule."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _select_strings(
    strings: list[ExtractedString], max_strings: int = 15
) -> list[ExtractedString]:
    """Select the best candidate strings for a rule."""
    suspicious = [s for s in strings if s.is_suspicious and not _is_common(s.value)]
    normal = [s for s in strings if not s.is_suspicious and not _is_common(s.value)]

    selected: list[ExtractedString] = []
    seen_values: set[str] = set()

    for s in suspicious:
        if s.value not in seen_values and len(selected) < max_strings:
            selected.append(s)
            seen_values.add(s.value)

    for s in normal:
        if s.value not in seen_values and len(selected) < max_strings:
            if len(s.value) >= 10:
                selected.append(s)
                seen_values.add(s.value)

    return selected


def _determine_confidence(selected: list[ExtractedString]) -> str:
    """Determine confidence level based on selected strings."""
    suspicious_count = sum(1 for s in selected if s.is_suspicious)
    if suspicious_count >= 5:
        return "high"
    if suspicious_count >= 2:
        return "medium"
    return "low"


def _build_rule_name(source_path: Path) -> str:
    """Generate a rule name from the source file name."""
    stem = source_path.stem
    name = re.sub(r"[^a-zA-Z0-9_]", "_", stem)
    if name[0].isdigit():
        name = "rule_" + name
    return f"autogen_{name}"


def _compute_sha256(path: Path) -> str:
    """Compute SHA-256 hash of a file."""
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def generate_rule(
    sample_path: Path,
    max_strings: int = 15,
    min_string_length: int = 6,
    author: str = "yara-forge (auto-generated)",
) -> GeneratedRule | None:
    """Generate a YARA rule from a sample file."""
    if not sample_path.is_file():
        return None

    all_strings = extract_strings(sample_path, min_length=min_string_length)
    if not all_strings:
        return None

    selected = _select_strings(all_strings, max_strings)
    if len(selected) < 2:
        return None

    rule_name = _build_rule_name(sample_path)
    file_hash = _compute_sha256(sample_path)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    string_defs: list[str] = []
    for i, s in enumerate(selected):
        escaped = _escape_yara_string(s.value)
        if s.string_type == "wide":
            string_defs.append(f'        $s{i} = "{escaped}" wide ascii')
        else:
            string_defs.append(f'        $s{i} = "{escaped}"')

    threshold = max(2, len(selected) // 3)

    condition_parts = [f"{threshold} of them"]
    file_size = sample_path.stat().st_size
    if file_size < 10 * 1024 * 1024:
        size_limit = max(file_size * 3, 1024 * 1024)
        condition_parts.append(f"filesize < {size_limit}")

    condition = " and ".join(condition_parts)

    strings_block = "\n".join(string_defs)
    raw_text = f"""rule {rule_name}
{{
    meta:
        author = "{author}"
        date = "{today}"
        description = "Auto-generated rule from {sample_path.name}"
        sha256 = "{file_hash}"
        generated_by = "yara-forge"

    strings:
{strings_block}

    condition:
        {condition}
}}
"""

    meta = {
        "author": author,
        "date": today,
        "description": f"Auto-generated rule from {sample_path.name}",
        "sha256": file_hash,
        "generated_by": "yara-forge",
    }

    yara_rule = YaraRule(
        name=rule_name,
        raw_text=raw_text,
        meta=meta,
        strings=[sd.strip() for sd in string_defs],
        condition=condition,
        tags=[],
        imports=[],
    )

    confidence = _determine_confidence(selected)

    return GeneratedRule(
        rule=yara_rule,
        source_file=str(sample_path),
        confidence=confidence,
    )
