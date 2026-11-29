"""Data models for yara-forge."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class YaraRule:
    """Parsed YARA rule."""

    name: str
    raw_text: str
    meta: dict[str, str] = field(default_factory=dict)
    strings: list[str] = field(default_factory=list)
    condition: str = ""
    tags: list[str] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)


@dataclass
class ValidationResult:
    """Result of YARA rule validation."""

    rule_name: str
    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class ScanMatch:
    """A YARA rule match against a file."""

    rule_name: str
    file_path: str
    matched_strings: list[tuple[int, str, bytes]] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)


@dataclass
class ExtractedString:
    """A string extracted from a binary or text file."""

    value: str
    string_type: str  # ascii, wide, hex
    offset: int
    is_suspicious: bool = False
    reason: Optional[str] = None


@dataclass
class QualityScore:
    """Quality score for a YARA rule."""

    rule_name: str
    score: int
    breakdown: dict[str, int] = field(default_factory=dict)
    recommendations: list[str] = field(default_factory=list)


@dataclass
class GeneratedRule:
    """An auto-generated YARA rule."""

    rule: YaraRule
    source_file: str
    confidence: str  # high, medium, low
