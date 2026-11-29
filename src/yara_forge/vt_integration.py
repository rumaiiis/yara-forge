"""Optional VirusTotal integration for YARA rule development."""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Optional
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

logger = logging.getLogger(__name__)

VT_BASE_URL = "https://www.virustotal.com/api/v3"


def _get_api_key() -> Optional[str]:
    """Get VT API key from environment."""
    return os.environ.get("VT_API_KEY")


def _vt_request(endpoint: str, api_key: str) -> Optional[dict[str, Any]]:
    """Make a GET request to the VirusTotal API."""
    url = f"{VT_BASE_URL}/{endpoint}"
    req = Request(url, headers={"x-apikey": api_key})
    try:
        with urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except HTTPError as exc:
        if exc.code == 404:
            logger.info("Not found on VirusTotal: %s", endpoint)
        elif exc.code == 429:
            logger.warning("VirusTotal rate limit reached")
        else:
            logger.error("VirusTotal HTTP error %d: %s", exc.code, exc.reason)
        return None
    except URLError as exc:
        logger.error("VirusTotal request failed: %s", exc.reason)
        return None


def lookup_hash(file_hash: str) -> Optional[dict[str, Any]]:
    """Look up a file hash on VirusTotal."""
    api_key = _get_api_key()
    if not api_key:
        logger.info("VT_API_KEY not set, skipping VirusTotal lookup")
        return None

    result = _vt_request(f"files/{file_hash}", api_key)
    if not result:
        return None

    attrs = result.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    return {
        "hash": file_hash,
        "detection_name": attrs.get("popular_threat_classification", {})
        .get("suggested_threat_label", "unknown"),
        "malicious": stats.get("malicious", 0),
        "undetected": stats.get("undetected", 0),
        "total_engines": sum(stats.values()) if stats else 0,
        "file_type": attrs.get("type_description", "unknown"),
        "file_size": attrs.get("size", 0),
        "first_submission": attrs.get("first_submission_date", 0),
        "tags": attrs.get("tags", []),
    }


def lookup_domain(domain: str) -> Optional[dict[str, Any]]:
    """Look up a domain on VirusTotal."""
    api_key = _get_api_key()
    if not api_key:
        logger.info("VT_API_KEY not set, skipping VirusTotal lookup")
        return None

    result = _vt_request(f"domains/{domain}", api_key)
    if not result:
        return None

    attrs = result.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    return {
        "domain": domain,
        "malicious": stats.get("malicious", 0),
        "harmless": stats.get("harmless", 0),
        "categories": attrs.get("categories", {}),
        "registrar": attrs.get("registrar", "unknown"),
    }


def get_yara_matches(file_hash: str) -> Optional[list[str]]:
    """Get YARA ruleset names that matched a file on VirusTotal."""
    api_key = _get_api_key()
    if not api_key:
        logger.info("VT_API_KEY not set, skipping YARA match lookup")
        return None

    result = _vt_request(f"files/{file_hash}/behaviour_summary", api_key)
    if not result:
        return None

    data = result.get("data", {})
    return data.get("yara_rules_match", [])


def is_available() -> bool:
    """Check if VT integration is configured."""
    return _get_api_key() is not None
