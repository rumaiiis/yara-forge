"""Extract and analyse strings from binary and text files."""

from __future__ import annotations

import re
from pathlib import Path

from .models import ExtractedString

SUSPICIOUS_APIS = {
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtect",
    "CreateRemoteThread",
    "WriteProcessMemory",
    "ReadProcessMemory",
    "NtCreateThreadEx",
    "RtlCreateUserThread",
    "OpenProcess",
    "CreateProcessA",
    "CreateProcessW",
    "WinExec",
    "ShellExecuteA",
    "ShellExecuteW",
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "InternetOpenA",
    "InternetOpenUrlA",
    "HttpSendRequestA",
    "LoadLibraryA",
    "LoadLibraryW",
    "GetProcAddress",
    "RegSetValueExA",
    "RegSetValueExW",
    "CryptEncrypt",
    "CryptDecrypt",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
}

SUSPICIOUS_TOOLS = {
    "mimikatz",
    "cobalt",
    "beacon",
    "meterpreter",
    "powersploit",
    "bloodhound",
    "sharphound",
    "rubeus",
    "psexec",
    "procdump",
    "lazagne",
}

_URL_PATTERN = re.compile(r"https?://[^\s\"'<>\x00]+", re.IGNORECASE)
_IP_PATTERN = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
_REGISTRY_PATTERN = re.compile(r"HK[A-Z_]{2,}\\[^\s\"'\x00]+", re.IGNORECASE)
_FILE_PATH_WIN = re.compile(r"[A-Za-z]:\\[^\s\"'\x00]{4,}")
_BASE64_BLOCK = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def extract_ascii_strings(data: bytes, min_length: int = 6) -> list[ExtractedString]:
    """Extract printable ASCII strings from raw bytes."""
    results: list[ExtractedString] = []
    current: list[int] = []
    start = 0
    for i, b in enumerate(data):
        if 0x20 <= b < 0x7F:
            if not current:
                start = i
            current.append(b)
        else:
            if len(current) >= min_length:
                value = bytes(current).decode("ascii")
                es = ExtractedString(value=value, string_type="ascii", offset=start)
                _classify(es)
                results.append(es)
            current = []
    if len(current) >= min_length:
        value = bytes(current).decode("ascii")
        es = ExtractedString(value=value, string_type="ascii", offset=start)
        _classify(es)
        results.append(es)
    return results


def extract_wide_strings(data: bytes, min_length: int = 6) -> list[ExtractedString]:
    """Extract UTF-16LE (wide) strings from raw bytes."""
    results: list[ExtractedString] = []
    current: list[int] = []
    start = 0
    i = 0
    while i + 1 < len(data):
        low, high = data[i], data[i + 1]
        if high == 0 and 0x20 <= low < 0x7F:
            if not current:
                start = i
            current.append(low)
        else:
            if len(current) >= min_length:
                value = bytes(current).decode("ascii")
                es = ExtractedString(value=value, string_type="wide", offset=start)
                _classify(es)
                results.append(es)
            current = []
        i += 2
    if len(current) >= min_length:
        value = bytes(current).decode("ascii")
        es = ExtractedString(value=value, string_type="wide", offset=start)
        _classify(es)
        results.append(es)
    return results


def _classify(es: ExtractedString) -> None:
    """Classify a string as suspicious or benign."""
    value = es.value

    for api in SUSPICIOUS_APIS:
        if api.lower() in value.lower():
            es.is_suspicious = True
            es.reason = f"Suspicious API call: {api}"
            return

    for tool in SUSPICIOUS_TOOLS:
        if tool.lower() in value.lower():
            es.is_suspicious = True
            es.reason = f"Known offensive tool reference: {tool}"
            return

    if _URL_PATTERN.search(value):
        es.is_suspicious = True
        es.reason = "Contains URL"
        return

    if _IP_PATTERN.search(value):
        es.is_suspicious = True
        es.reason = "Contains IP address"
        return

    if _REGISTRY_PATTERN.search(value):
        es.is_suspicious = True
        es.reason = "Contains registry key path"
        return

    if _FILE_PATH_WIN.search(value):
        es.is_suspicious = True
        es.reason = "Contains Windows file path"
        return

    if _BASE64_BLOCK.search(value):
        es.is_suspicious = True
        es.reason = "Contains possible base64-encoded data"
        return

    cmd_indicators = ["cmd.exe", "/bin/sh", "/bin/bash", "powershell", "whoami", "net user"]
    for indicator in cmd_indicators:
        if indicator.lower() in value.lower():
            es.is_suspicious = True
            es.reason = f"Command execution indicator: {indicator}"
            return


def extract_strings(
    path: Path, min_length: int = 6
) -> list[ExtractedString]:
    """Extract all interesting strings from a file."""
    data = path.read_bytes()
    ascii_strings = extract_ascii_strings(data, min_length)
    wide_strings = extract_wide_strings(data, min_length)

    all_strings = ascii_strings + wide_strings

    seen: set[str] = set()
    deduped: list[ExtractedString] = []
    for s in all_strings:
        if s.value not in seen:
            seen.add(s.value)
            deduped.append(s)

    deduped.sort(key=lambda s: (not s.is_suspicious, s.offset))
    return deduped
