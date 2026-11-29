"""Tests for string extraction."""

from yara_forge.string_extractor import extract_strings, extract_ascii_strings


def test_extract_from_suspicious_bin(suspicious_bin):
    strings = extract_strings(suspicious_bin)
    assert len(strings) > 0
    values = [s.value for s in strings]
    assert any("198.51.100.44" in v for v in values)
    assert any("VirtualAlloc" in v for v in values)


def test_suspicious_strings_flagged(suspicious_bin):
    strings = extract_strings(suspicious_bin)
    suspicious = [s for s in strings if s.is_suspicious]
    assert len(suspicious) >= 5


def test_url_flagged(suspicious_bin):
    strings = extract_strings(suspicious_bin)
    url_strings = [s for s in strings if s.reason and "URL" in s.reason]
    assert len(url_strings) >= 1


def test_api_call_flagged(suspicious_bin):
    strings = extract_strings(suspicious_bin)
    api_strings = [s for s in strings if s.reason and "API" in s.reason]
    assert len(api_strings) >= 1


def test_clean_document_no_suspicious(clean_document):
    strings = extract_strings(clean_document)
    suspicious = [s for s in strings if s.is_suspicious]
    assert len(suspicious) == 0


def test_benign_script_minimal_suspicious(benign_script):
    strings = extract_strings(benign_script)
    suspicious = [s for s in strings if s.is_suspicious]
    assert len(suspicious) <= 2


def test_min_length_filter():
    data = b"AB\x00longerstringhere\x00XY\x00"
    results = extract_ascii_strings(data, min_length=10)
    assert len(results) == 1
    assert results[0].value == "longerstringhere"


def test_suspicious_sorted_first(suspicious_bin):
    strings = extract_strings(suspicious_bin)
    if len(strings) > 1:
        first_suspicious_idx = None
        first_normal_idx = None
        for i, s in enumerate(strings):
            if s.is_suspicious and first_suspicious_idx is None:
                first_suspicious_idx = i
            if not s.is_suspicious and first_normal_idx is None:
                first_normal_idx = i
        if first_suspicious_idx is not None and first_normal_idx is not None:
            assert first_suspicious_idx < first_normal_idx


def test_registry_key_flagged(suspicious_bin):
    strings = extract_strings(suspicious_bin)
    registry = [s for s in strings if s.reason and "registry" in s.reason.lower()]
    assert len(registry) >= 1


def test_tool_reference_flagged(suspicious_bin):
    strings = extract_strings(suspicious_bin)
    tools = [s for s in strings if s.reason and "tool" in s.reason.lower()]
    assert len(tools) >= 1
