"""Inline SVG chart generators for yara-forge reports."""

from __future__ import annotations

import math


def quality_gauge_svg(score: int, label: str = "Quality") -> str:
    """Semicircular gauge for a 0-100 quality score."""
    pct = min(score / 100, 1.0)
    if pct >= 0.7:
        color = "#00ff88"
    elif pct >= 0.4:
        color = "#f1c40f"
    else:
        color = "#e74c3c"

    w, h = 200, 120
    cx, cy, r = 100, 100, 75
    start_angle = math.pi
    end_angle = start_angle + math.pi * pct
    sx, sy = cx + r * math.cos(start_angle), cy + r * math.sin(start_angle)
    ex, ey = cx + r * math.cos(end_angle), cy + r * math.sin(end_angle)
    large_arc = 1 if pct > 0.5 else 0

    return f"""<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}" xmlns="http://www.w3.org/2000/svg">
  <path d="M {cx - r} {cy} A {r} {r} 0 1 1 {cx + r} {cy}" fill="none" stroke="#1a1f1a" stroke-width="14" stroke-linecap="round"/>
  <path d="M {sx:.1f} {sy:.1f} A {r} {r} 0 {large_arc} 1 {ex:.1f} {ey:.1f}" fill="none" stroke="{color}" stroke-width="14" stroke-linecap="round"/>
  <text x="{cx}" y="{cy - 8}" text-anchor="middle" font-family="monospace" font-size="30" font-weight="bold" fill="{color}">{score}</text>
  <text x="{cx}" y="{cy + 12}" text-anchor="middle" font-family="sans-serif" font-size="11" fill="#8b949e">{label}</text>
</svg>"""


def string_type_pie_svg(ascii_count: int, wide_count: int, hex_count: int) -> str:
    """Pie chart showing string type distribution."""
    total = ascii_count + wide_count + hex_count
    if total == 0:
        return ""

    cx, cy, r = 60, 60, 50
    w = 240

    slices = [
        ("ASCII", ascii_count, "#00ff88"),
        ("Wide", wide_count, "#3498db"),
        ("Hex", hex_count, "#f1c40f"),
    ]
    slices = [(n, c, col) for n, c, col in slices if c > 0]

    lines = [f'<svg width="{w}" height="130" xmlns="http://www.w3.org/2000/svg">']

    if len(slices) == 1:
        lines.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{slices[0][2]}"/>')
    else:
        offset = -0.25
        for name, count, color in slices:
            pct = count / total
            a1 = 2 * math.pi * offset
            a2 = 2 * math.pi * (offset + pct)
            x1 = cx + r * math.cos(a1)
            y1 = cy + r * math.sin(a1)
            x2 = cx + r * math.cos(a2)
            y2 = cy + r * math.sin(a2)
            large = 1 if pct > 0.5 else 0
            lines.append(f'<path d="M {cx} {cy} L {x1:.1f} {y1:.1f} A {r} {r} 0 {large} 1 {x2:.1f} {y2:.1f} Z" fill="{color}"/>')
            offset += pct

    legend_x = 130
    ly = 30
    for name, count, color in slices:
        lines.append(f'<rect x="{legend_x}" y="{ly}" width="10" height="10" rx="2" fill="{color}"/>')
        lines.append(f'<text x="{legend_x + 16}" y="{ly + 9}" font-family="sans-serif" font-size="11" fill="#c8e6c9">{name} ({count})</text>')
        ly += 22

    lines.append("</svg>")
    return "\n".join(lines)


def horizontal_bar_chart(data: dict[str, int], title: str = "", width: int = 400) -> str:
    """Generic horizontal bar chart."""
    if not data:
        return ""

    bar_h, gap = 24, 5
    label_w = 120
    chart_w = width - label_w - 50
    max_val = max(data.values()) or 1
    total_h = len(data) * (bar_h + gap) + gap + (20 if title else 0)

    lines = [f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">']
    y = 0
    if title:
        lines.append(f'<text x="{width // 2}" y="14" text-anchor="middle" font-family="sans-serif" font-size="12" fill="#8b949e">{title}</text>')
        y = 20

    for label, value in data.items():
        bar_w = max(2, int((value / max_val) * chart_w))
        lines.append(f'<text x="{label_w - 6}" y="{y + bar_h // 2 + 4}" text-anchor="end" font-family="monospace" font-size="10" fill="#c8e6c9">{label[:18]}</text>')
        lines.append(f'<rect x="{label_w}" y="{y}" width="{bar_w}" height="{bar_h}" rx="3" fill="#00ff88" opacity="0.8"/>')
        lines.append(f'<text x="{label_w + bar_w + 6}" y="{y + bar_h // 2 + 4}" font-family="monospace" font-size="10" fill="#00ff88">{value}</text>')
        y += bar_h + gap

    lines.append("</svg>")
    return "\n".join(lines)
