"""Shared fixtures for yara-forge tests."""

from pathlib import Path

import pytest

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"
SYNTHETIC_DIR = SAMPLES_DIR / "synthetic"
RULES_DIR = SAMPLES_DIR / "rules"


@pytest.fixture
def suspicious_bin() -> Path:
    return SYNTHETIC_DIR / "suspicious_strings.bin"


@pytest.fixture
def benign_script() -> Path:
    return SYNTHETIC_DIR / "benign_script.ps1"


@pytest.fixture
def clean_document() -> Path:
    return SYNTHETIC_DIR / "clean_document.txt"


@pytest.fixture
def webshell_rule() -> Path:
    return RULES_DIR / "example_webshell.yar"


@pytest.fixture
def packer_rule() -> Path:
    return RULES_DIR / "example_packer.yar"


@pytest.fixture
def ransomware_rule() -> Path:
    return RULES_DIR / "example_ransomware.yar"


@pytest.fixture
def all_rules_dir() -> Path:
    return RULES_DIR
