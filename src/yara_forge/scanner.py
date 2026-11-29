"""Scan files against YARA rules."""

from __future__ import annotations

import logging
from pathlib import Path

from .models import ScanMatch

logger = logging.getLogger(__name__)

try:
    import yara

    HAS_YARA = True
except ImportError:
    HAS_YARA = False

DEFAULT_MAX_SIZE = 50 * 1024 * 1024  # 50 MB
DEFAULT_TIMEOUT = 60


def scan_file(
    rules_path: Path,
    target_path: Path,
    timeout: int = DEFAULT_TIMEOUT,
    max_size: int = DEFAULT_MAX_SIZE,
) -> list[ScanMatch]:
    """Scan a single file against YARA rules."""
    if not HAS_YARA:
        logger.error(
            "yara-python is not installed. Install it with: pip install yara-python"
        )
        return []

    if not target_path.is_file():
        logger.warning("Target is not a file: %s", target_path)
        return []

    if target_path.stat().st_size > max_size:
        logger.warning("File exceeds size limit (%d bytes), skipping: %s", max_size, target_path)
        return []

    compiled = _compile_rules(rules_path)
    if compiled is None:
        return []

    matches: list[ScanMatch] = []
    try:
        yara_matches = compiled.match(str(target_path), timeout=timeout)
        for m in yara_matches:
            matched_strings = []
            for s in m.strings:
                for instance in s.instances:
                    matched_strings.append(
                        (instance.offset, s.identifier, bytes(instance.matched_data))
                    )
            matches.append(
                ScanMatch(
                    rule_name=m.rule,
                    file_path=str(target_path),
                    matched_strings=matched_strings,
                    tags=list(m.tags),
                )
            )
    except yara.TimeoutError:
        logger.warning("Scan timed out for: %s", target_path)
    except yara.Error as exc:
        logger.error("YARA scan error for %s: %s", target_path, exc)

    return matches


def scan_directory(
    rules_path: Path,
    target_dir: Path,
    timeout: int = DEFAULT_TIMEOUT,
    max_size: int = DEFAULT_MAX_SIZE,
) -> list[ScanMatch]:
    """Scan all files in a directory recursively."""
    if not HAS_YARA:
        logger.error(
            "yara-python is not installed. Install it with: pip install yara-python"
        )
        return []

    if not target_dir.is_dir():
        logger.warning("Target is not a directory: %s", target_dir)
        return []

    compiled = _compile_rules(rules_path)
    if compiled is None:
        return []

    all_matches: list[ScanMatch] = []
    for file_path in sorted(target_dir.rglob("*")):
        if not file_path.is_file():
            continue
        if file_path.stat().st_size > max_size:
            logger.debug("Skipping large file: %s", file_path)
            continue
        try:
            yara_matches = compiled.match(str(file_path), timeout=timeout)
            for m in yara_matches:
                matched_strings = []
                for s in m.strings:
                    for instance in s.instances:
                        matched_strings.append(
                            (instance.offset, s.identifier, bytes(instance.matched_data))
                        )
                all_matches.append(
                    ScanMatch(
                        rule_name=m.rule,
                        file_path=str(file_path),
                        matched_strings=matched_strings,
                        tags=list(m.tags),
                    )
                )
        except yara.TimeoutError:
            logger.warning("Scan timed out for: %s", file_path)
        except yara.Error as exc:
            logger.error("YARA scan error for %s: %s", file_path, exc)

    return all_matches


def is_available() -> bool:
    """Check if yara-python is available."""
    return HAS_YARA


def _compile_rules(rules_path: Path):
    """Compile YARA rules from a file or directory."""
    if not HAS_YARA:
        return None

    try:
        if rules_path.is_file():
            return yara.compile(filepath=str(rules_path))
        elif rules_path.is_dir():
            sources: dict[str, str] = {}
            for yar_file in sorted(rules_path.glob("*.yar")):
                sources[yar_file.stem] = yar_file.read_text(
                    encoding="utf-8", errors="replace"
                )
            for yar_file in sorted(rules_path.glob("*.yara")):
                sources[yar_file.stem] = yar_file.read_text(
                    encoding="utf-8", errors="replace"
                )
            if sources:
                return yara.compile(sources=sources)
            logger.warning("No .yar/.yara files found in: %s", rules_path)
            return None
        else:
            logger.error("Rules path does not exist: %s", rules_path)
            return None
    except yara.SyntaxError as exc:
        logger.error("Failed to compile YARA rules: %s", exc)
        return None
    except yara.Error as exc:
        logger.error("YARA error compiling rules: %s", exc)
        return None
