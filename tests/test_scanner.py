"""Tests for YARA scanner."""

from yara_forge.scanner import is_available


def test_scanner_availability_check():
    result = is_available()
    assert isinstance(result, bool)


def test_scanner_import_does_not_crash():
    from yara_forge import scanner
    assert hasattr(scanner, "scan_file")
    assert hasattr(scanner, "scan_directory")
    assert hasattr(scanner, "is_available")
