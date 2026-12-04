"""HTML report generation for yara-forge."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .charts import horizontal_bar_chart, quality_gauge_svg, string_type_pie_svg
from .models import GeneratedRule, QualityScore, ScanMatch, ValidationResult

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>yara-forge Report</title>
<style>
:root {{
    --bg: #0d1117;
    --surface: #161b22;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #58a6ff;
    --green: #3fb950;
    --red: #f85149;
    --yellow: #d29922;
    --orange: #db6d28;
}}
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif; padding: 24px; max-width: 1200px; margin: 0 auto; }}
h1 {{ color: var(--accent); margin-bottom: 8px; font-size: 24px; }}
h2 {{ color: var(--text); margin: 32px 0 16px; font-size: 20px; border-bottom: 1px solid var(--border); padding-bottom: 8px; }}
.subtitle {{ color: var(--muted); margin-bottom: 24px; }}
.cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }}
.card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 20px; text-align: center; }}
.card .number {{ font-size: 32px; font-weight: bold; color: var(--accent); }}
.card .label {{ color: var(--muted); font-size: 14px; margin-top: 4px; }}
table {{ width: 100%; border-collapse: collapse; margin: 16px 0; }}
th, td {{ padding: 10px 14px; text-align: left; border-bottom: 1px solid var(--border); }}
th {{ background: var(--surface); color: var(--muted); font-size: 13px; text-transform: uppercase; letter-spacing: 0.5px; }}
tr:hover {{ background: var(--surface); }}
.badge {{ display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 12px; font-weight: 600; }}
.badge-pass {{ background: #0d3520; color: var(--green); }}
.badge-fail {{ background: #3d1518; color: var(--red); }}
.badge-high {{ background: #3d2a08; color: var(--yellow); }}
.badge-medium {{ background: #2d1d04; color: var(--orange); }}
.badge-low {{ background: #0d2340; color: var(--accent); }}
.score-high {{ color: var(--green); }}
.score-medium {{ color: var(--yellow); }}
.score-low {{ color: var(--red); }}
pre {{ background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 16px; overflow-x: auto; font-size: 13px; margin: 8px 0; }}
.empty {{ color: var(--muted); font-style: italic; padding: 20px; text-align: center; }}
</style>
</head>
<body>
<h1>yara-forge Report</h1>
<p class="subtitle">Generated {timestamp}</p>

<div class="cards">
{cards_html}
</div>

<div style="display:flex;gap:2rem;flex-wrap:wrap;margin:1.5rem 0;align-items:flex-start;">
{charts_html}
</div>

{validation_html}
{quality_html}
{generated_html}
{scan_html}

</body>
</html>"""


def _score_class(score: int) -> str:
    if score >= 70:
        return "score-high"
    if score >= 40:
        return "score-medium"
    return "score-low"


def generate_html_report(
    validation_results: Optional[list[ValidationResult]] = None,
    quality_scores: Optional[list[QualityScore]] = None,
    generated_rules: Optional[list[GeneratedRule]] = None,
    scan_matches: Optional[list[ScanMatch]] = None,
) -> str:
    """Generate an HTML report from analysis results."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    cards: list[str] = []
    if validation_results:
        passed = sum(1 for v in validation_results if v.valid)
        total = len(validation_results)
        cards.append(
            f'<div class="card"><div class="number">{passed}/{total}</div>'
            f'<div class="label">Rules Valid</div></div>'
        )
    if quality_scores:
        avg = sum(q.score for q in quality_scores) // len(quality_scores)
        cards.append(
            f'<div class="card"><div class="number {_score_class(avg)}">{avg}</div>'
            f'<div class="label">Avg Quality Score</div></div>'
        )
    if generated_rules:
        cards.append(
            f'<div class="card"><div class="number">{len(generated_rules)}</div>'
            f'<div class="label">Rules Generated</div></div>'
        )
    if scan_matches:
        cards.append(
            f'<div class="card"><div class="number">{len(scan_matches)}</div>'
            f'<div class="label">Scan Matches</div></div>'
        )
    if not cards:
        cards.append(
            '<div class="card"><div class="number">0</div>'
            '<div class="label">Results</div></div>'
        )
    cards_html = "\n".join(cards)

    validation_html = ""
    if validation_results:
        rows = []
        for v in validation_results:
            badge = '<span class="badge badge-pass">PASS</span>' if v.valid else '<span class="badge badge-fail">FAIL</span>'
            errors = "; ".join(v.errors) if v.errors else "-"
            warnings = "; ".join(v.warnings) if v.warnings else "-"
            rows.append(f"<tr><td>{_esc(v.rule_name)}</td><td>{badge}</td><td>{_esc(errors)}</td><td>{_esc(warnings)}</td></tr>")
        validation_html = f"""<h2>Validation Results</h2>
<table>
<tr><th>Rule</th><th>Status</th><th>Errors</th><th>Warnings</th></tr>
{''.join(rows)}
</table>"""

    quality_html = ""
    if quality_scores:
        rows = []
        for q in quality_scores:
            sc = _score_class(q.score)
            recs = "; ".join(q.recommendations[:3]) if q.recommendations else "-"
            rows.append(
                f'<tr><td>{_esc(q.rule_name)}</td><td class="{sc}">{q.score}</td>'
                f"<td>{_esc(recs)}</td></tr>"
            )
        quality_html = f"""<h2>Quality Scores</h2>
<table>
<tr><th>Rule</th><th>Score</th><th>Recommendations</th></tr>
{''.join(rows)}
</table>"""

    generated_html = ""
    if generated_rules:
        rows = []
        for g in generated_rules:
            badge_class = {
                "high": "badge-pass",
                "medium": "badge-high",
                "low": "badge-fail",
            }.get(g.confidence, "badge-low")
            rows.append(
                f"<tr><td>{_esc(g.rule.name)}</td><td>{_esc(g.source_file)}</td>"
                f'<td><span class="badge {badge_class}">{g.confidence}</span></td>'
                f"<td>{len(g.rule.strings)}</td></tr>"
            )
        generated_html = f"""<h2>Generated Rules</h2>
<table>
<tr><th>Rule Name</th><th>Source</th><th>Confidence</th><th>Strings</th></tr>
{''.join(rows)}
</table>"""

    scan_html = ""
    if scan_matches:
        rows = []
        for m in scan_matches:
            string_count = len(m.matched_strings)
            rows.append(
                f"<tr><td>{_esc(m.rule_name)}</td><td>{_esc(m.file_path)}</td>"
                f"<td>{string_count}</td><td>{', '.join(m.tags) if m.tags else '-'}</td></tr>"
            )
        scan_html = f"""<h2>Scan Matches</h2>
<table>
<tr><th>Rule</th><th>File</th><th>Matched Strings</th><th>Tags</th></tr>
{''.join(rows)}
</table>"""

    chart_parts: list[str] = []
    if quality_scores:
        avg = sum(q.score for q in quality_scores) // len(quality_scores)
        chart_parts.append(f"<div>{quality_gauge_svg(avg, label='Avg Quality')}</div>")
    if scan_matches:
        matches_per_rule: dict[str, int] = {}
        for m in scan_matches:
            matches_per_rule[m.rule_name] = matches_per_rule.get(m.rule_name, 0) + 1
        chart_parts.append(f"<div>{horizontal_bar_chart(matches_per_rule, title='Matches per Rule')}</div>")
    if generated_rules:
        str_types: dict[str, int] = {"ASCII": 0, "Wide": 0, "Hex": 0}
        for g in generated_rules:
            for s in g.rule.strings:
                val = s.value if hasattr(s, "value") else str(s)
                if val.startswith("{"):
                    str_types["Hex"] += 1
                elif val.startswith("wide"):
                    str_types["Wide"] += 1
                else:
                    str_types["ASCII"] += 1
        chart_parts.append(f"<div>{string_type_pie_svg(str_types['ASCII'], str_types['Wide'], str_types['Hex'])}</div>")
    charts_html = "\n".join(chart_parts)

    return HTML_TEMPLATE.format(
        timestamp=timestamp,
        cards_html=cards_html,
        charts_html=charts_html,
        validation_html=validation_html,
        quality_html=quality_html,
        generated_html=generated_html,
        scan_html=scan_html,
    )


def write_report(
    output_dir: Path,
    validation_results: Optional[list[ValidationResult]] = None,
    quality_scores: Optional[list[QualityScore]] = None,
    generated_rules: Optional[list[GeneratedRule]] = None,
    scan_matches: Optional[list[ScanMatch]] = None,
) -> Path:
    """Write HTML report to disk."""
    output_dir.mkdir(parents=True, exist_ok=True)
    html = generate_html_report(validation_results, quality_scores, generated_rules, scan_matches)
    report_path = output_dir / "yara-forge-report.html"
    report_path.write_text(html, encoding="utf-8")
    return report_path


def _esc(text: str) -> str:
    """Escape HTML special characters."""
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )
