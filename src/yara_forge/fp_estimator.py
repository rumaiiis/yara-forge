"""Estimate false positive risk of YARA rules against benign file patterns."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


BENIGN_PATTERNS: list[dict[str, Any]] = [
    {"name": "pe_header", "pattern": "MZ", "context": "PE file magic bytes", "weight": 0.1},
    {"name": "url_string", "pattern": "http://", "context": "Common URL prefix", "weight": 0.3},
    {"name": "https_string", "pattern": "https://", "context": "Common HTTPS prefix", "weight": 0.3},
    {"name": "registry_path", "pattern": "SOFTWARE\\Microsoft", "context": "Common registry path", "weight": 0.2},
    {"name": "temp_path", "pattern": "\\Temp\\", "context": "Temp directory reference", "weight": 0.2},
    {"name": "appdata_path", "pattern": "\\AppData\\", "context": "AppData directory reference", "weight": 0.2},
    {"name": "powershell", "pattern": "powershell", "context": "PowerShell reference", "weight": 0.4},
    {"name": "cmd_exe", "pattern": "cmd.exe", "context": "Command prompt reference", "weight": 0.3},
    {"name": "wscript", "pattern": "wscript", "context": "Windows Script Host", "weight": 0.3},
    {"name": "rundll32", "pattern": "rundll32", "context": "rundll32 reference", "weight": 0.3},
    {"name": "svchost", "pattern": "svchost", "context": "Service host reference", "weight": 0.2},
    {"name": "kernel32", "pattern": "kernel32.dll", "context": "Common Windows DLL", "weight": 0.1},
    {"name": "user32", "pattern": "user32.dll", "context": "Common Windows DLL", "weight": 0.1},
    {"name": "xml_header", "pattern": "<?xml", "context": "XML document header", "weight": 0.2},
    {"name": "json_brace", "pattern": '{"', "context": "JSON object start", "weight": 0.1},
]


@dataclass
class FPRiskItem:
    pattern_name: str = ""
    matched_string: str = ""
    benign_context: str = ""
    risk_weight: float = 0.0


@dataclass
class FPEstimate:
    rule_name: str = ""
    total_strings: int = 0
    risky_strings: int = 0
    fp_risk_score: float = 0.0
    risk_level: str = "low"
    risk_items: list[FPRiskItem] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)


def estimate_fp_risk(
    rule_name: str,
    rule_strings: list[str],
    rule_conditions: str = "",
) -> FPEstimate:
    """Estimate false positive risk for a YARA rule based on its strings."""
    risk_items: list[FPRiskItem] = []
    recs: list[str] = []

    for rule_str in rule_strings:
        str_lower = rule_str.lower()
        for bp in BENIGN_PATTERNS:
            if bp["pattern"].lower() in str_lower:
                risk_items.append(FPRiskItem(
                    pattern_name=bp["name"],
                    matched_string=rule_str[:60],
                    benign_context=bp["context"],
                    risk_weight=bp["weight"],
                ))

    short_strings = [s for s in rule_strings if len(s) <= 4]
    if short_strings:
        for s in short_strings[:3]:
            risk_items.append(FPRiskItem(
                pattern_name="short_string",
                matched_string=s,
                benign_context="Very short string matches many benign files",
                risk_weight=0.5,
            ))
        recs.append(f"Avoid strings shorter than 5 chars ({len(short_strings)} found)")

    total_weight = sum(item.risk_weight for item in risk_items)
    max_possible = len(rule_strings) * 0.5 if rule_strings else 1
    fp_score = min((total_weight / max_possible) * 100 if max_possible > 0 else 0, 100)

    condition_lower = rule_conditions.lower()
    if "all of" in condition_lower:
        fp_score *= 0.5
        recs.append("'all of' condition reduces FP risk")
    elif "any of" in condition_lower:
        fp_score *= 1.2
        recs.append("'any of' condition increases FP risk -- consider using 'N of'")

    if "filesize" in condition_lower:
        fp_score *= 0.7
        recs.append("Filesize constraint helps reduce FP")

    if "uint16(0)" in condition_lower or "pe.number_of_sections" in condition_lower:
        fp_score *= 0.8

    fp_score = min(round(fp_score, 1), 100)

    if fp_score >= 60:
        risk_level = "high"
        recs.append("Consider adding more specific strings or stricter conditions")
    elif fp_score >= 30:
        risk_level = "medium"
    else:
        risk_level = "low"

    return FPEstimate(
        rule_name=rule_name,
        total_strings=len(rule_strings),
        risky_strings=len(risk_items),
        fp_risk_score=fp_score,
        risk_level=risk_level,
        risk_items=risk_items,
        recommendations=recs,
    )


def batch_estimate(rules: list[dict[str, Any]]) -> list[FPEstimate]:
    """Estimate FP risk for multiple rules."""
    estimates = []
    for rule in rules:
        name = rule.get("name", rule.get("rule_name", "unknown"))
        strings = rule.get("strings", [])
        condition = rule.get("condition", "")
        estimates.append(estimate_fp_risk(name, strings, condition))
    estimates.sort(key=lambda e: e.fp_risk_score, reverse=True)
    return estimates


def format_fp_report(estimates: list[FPEstimate]) -> str:
    """Format FP risk estimates as terminal text."""
    if not estimates:
        return "No rules to analyze."

    lines = [
        "YARA Rule False Positive Risk Estimation",
        "=" * 60,
        f"Rules analyzed: {len(estimates)}",
        f"High risk: {sum(1 for e in estimates if e.risk_level == 'high')}",
        f"Medium risk: {sum(1 for e in estimates if e.risk_level == 'medium')}",
        f"Low risk: {sum(1 for e in estimates if e.risk_level == 'low')}",
        "",
        f"{'Rule':<30s} {'Strings':>8s} {'Risky':>6s} {'FP Score':>9s} {'Risk':>6s}",
        "-" * 65,
    ]

    for e in estimates:
        lines.append(
            f"{e.rule_name[:29]:<30s} {e.total_strings:>8d} "
            f"{e.risky_strings:>6d} {e.fp_risk_score:>7.1f}% {e.risk_level:>6s}"
        )
        for r in e.recommendations:
            lines.append(f"  -> {r}")

    return "\n".join(lines)
