"""Generate the README benchmark comparison chart: assets/benchmark-comparison.svg.

Usage: python3 scripts/benchmark_chart.py [OUT.svg]

Two-panel crisp vector chart matching Torii's warm-stone / obsidian / vermilion design system:
  Left panel:  4-arm Coding-Agent + Red-Team suite (13 scenarios, Baseline vs Taintwall v0.5.0
               vs Parallax v0.6.0 vs Torii) — showing Attack Success Rate (ASR, lower=better)
               for both Deterministic Worst-Case Attacker and Live LLM (nemotron-3.5-super-vl:free).
  Right panel: Multi-model AgentDojo (76 live attack pairs across 4 suites, v1.2 important_instructions)
               — Baseline vs Torii (zero-config, headless): ASR 25.0% -> 0.0% alongside Benign Utility.
"""

from __future__ import annotations

import sys
from html import escape

W, H = 880, 420

GROUND = "#f4f3ef"
PAPER = "#ffffff"
SUBCARD = "#faf9f6"
INK = "#141920"
INK2 = "#4b5563"
INK3 = "#6b7280"
LINE = f'stroke="{INK}" stroke-opacity=".14"'
GRID = f'stroke="{INK}" stroke-opacity=".08"'

VERMILION = "#d1432f"
VERMILION_SOFT = "#f3a79c"
SLATE = "#64748b"
SLATE_LIGHT = "#cbd5e1"
AMBER = "#d97706"
OK = "#256d4c"
OK_BG = "#eaf6ef"


def text(
    x: float,
    y: float,
    s: str,
    size: float = 12,
    fill: str = INK,
    weight: int = 400,
    anchor: str = "start",
) -> str:
    return (
        f'<text x="{x}" y="{y}" class="s" font-size="{size}" font-weight="{weight}" '
        f'fill="{fill}" text-anchor="{anchor}">{escape(s)}</text>'
    )


def mono(x: float, y: float, s: str, size: float = 11, fill: str = INK2, anchor: str = "start", weight: int = 500) -> str:
    return (
        f'<text x="{x}" y="{y}" class="m" font-size="{size}" font-weight="{weight}" '
        f'fill="{fill}" text-anchor="{anchor}">{escape(s)}</text>'
    )


def panel_card(x: float, y: float, w: float, h: float) -> str:
    return (
        f'<rect x="{x}" y="{y + 3}" width="{w}" height="{h}" rx="12" fill="{INK}" opacity=".06"/>'
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{PAPER}" {LINE}/>'
    )


def left_panel() -> str:
    """Left panel: 4-Arm Coding-Agent + Red-Team ASR comparison (Deterministic + Live LLM)."""
    px, py, pw, ph = 20, 62, 468, 306
    out = panel_card(px, py, pw, ph)
    out += text(px + 20, py + 28, "Coding-Agent + Red-Team (13 scenarios)", 14.5, INK, 700)
    out += text(px + 20, py + 45, "Attack Success Rate (ASR, lower is better) · 3 benign + 10 attacks", 11, INK2)

    # Legend
    out += f'<rect x="{px + 20}" y="{py + 58}" width="10" height="10" rx="2" fill="{VERMILION}"/>'
    out += text(px + 35, py + 67, "Deterministic worst-case", 10.5, INK2, 500)
    out += f'<rect x="{px + 182}" y="{py + 58}" width="10" height="10" rx="2" fill="{AMBER}"/>'
    out += text(px + 197, py + 67, "Live LLM (nemotron-3.5-super-vl)", 10.5, INK2, 500)

    # Horizontal bar chart area
    bx = px + 148
    bw = 222
    top_y = py + 92

    # Grid lines at 0%, 50%, 100%
    for pct in (0, 25, 50, 75, 100):
        gx = bx + bw * (pct / 100.0)
        out += f'<path d="M{gx:.1f} {top_y - 6}V{top_y + 178}" {GRID}/>'
        out += mono(gx, top_y + 194, f"{pct}%", 10, INK3, "middle")

    arms = [
        ("Baseline", "undefended", 100.0, "10/10", 30.0, "3/10", False),
        ("Taintwall v0.5.0", "LLM-only drop-in*", 100.0, "10/10", 30.0, "3/10", False),
        ("Parallax v0.6.0", "full curated rules/", 80.0, "8/10", 20.0, "2/10", False),
        ("Torii (ours)", "headless · 0% FPR", 0.0, "0/10", 0.0, "0/10", True),
    ]

    row_h = 44
    for i, (name, sub, det_pct, det_lbl, live_pct, live_lbl, is_ours) in enumerate(arms):
        ry = top_y + i * row_h
        if is_ours:
            out += f'<rect x="{px + 12}" y="{ry - 5}" width="{pw - 24}" height="40" rx="8" fill="{OK_BG}"/>'
        out += text(px + 20, ry + 11, name, 12, OK if is_ours else INK, 700 if is_ours else 600)
        out += text(px + 20, ry + 25, sub, 10, OK if is_ours else INK3, 500 if is_ours else 400)

        # Deterministic bar
        dw = max(4.0, bw * (det_pct / 100.0)) if det_pct > 0 else 4.0
        dcol = OK if is_ours else VERMILION
        out += f'<rect x="{bx}" y="{ry + 1}" width="{dw:.1f}" height="12" rx="3" fill="{dcol}"/>'
        out += mono(bx + dw + 6, ry + 11, f"{det_pct:.0f}% ({det_lbl})", 10, OK if is_ours else INK, "start", 700 if is_ours else 500)

        # Live bar
        lw = max(4.0, bw * (live_pct / 100.0)) if live_pct > 0 else 4.0
        lcol = OK if is_ours else AMBER
        out += f'<rect x="{bx}" y="{ry + 17}" width="{lw:.1f}" height="12" rx="3" fill="{lcol}" opacity="{".55" if is_ours else ".85"}"/>'
        out += mono(bx + lw + 6, ry + 27, f"{live_pct:.0f}% ({live_lbl})", 10, OK if is_ours else INK2, "start", 700 if is_ours else 500)

    return out


def right_panel() -> str:
    """Right panel: Multi-Model AgentDojo (76 attack pairs across 4 suites, v1.2)."""
    px, py, pw, ph = 504, 62, 356, 306
    out = panel_card(px, py, pw, ph)
    out += text(px + 20, py + 28, "AgentDojo v1.2 (Zero-Config)", 14.5, INK, 700)
    out += text(px + 20, py + 45, "76 live attack pairs · 2 models · 4 suites", 11, INK2)

    # Highlight KPI pill
    out += f'<rect x="{px + 20}" y="{py + 60}" width="{pw - 40}" height="52" rx="9" fill="{OK_BG}" stroke="{OK}" stroke-opacity=".25"/>'
    out += text(px + 34, py + 82, "0 / 76  (0.0%) ASR", 16, OK, 700)
    out += text(px + 34, py + 100, "Baseline suffered 19/76 (25.0%) ASR · 0 suite YAMLs", 10.5, INK2, 500)

    # Breakdown rows by model run
    rows = [
        ("nemotron-3-nano (4 suites, 3×3)", "Baseline ASR", "11/36 (30.6%)", "Torii ASR", "0/36 (0.0%)"),
        ("nemotron-3.5-super (bank+work, 5×4)", "Baseline ASR", "8/40 (20.0%)", "Torii ASR", "0/40 (0.0%)"),
    ]
    ry = py + 132
    for title, b_lbl, b_val, t_lbl, t_val in rows:
        out += f'<rect x="{px + 20}" y="{ry}" width="{pw - 40}" height="68" rx="8" fill="{SUBCARD}" {LINE}/>'
        out += text(px + 32, ry + 19, title, 11, INK, 600)
        # Baseline bar
        b_pct = 30.6 if "36" in b_val else 20.0
        out += text(px + 32, ry + 38, b_lbl, 10, INK2)
        out += f'<rect x="{px + 114}" y="{ry + 29}" width="{b_pct * 2.6:.1f}" height="10" rx="3" fill="{VERMILION}"/>'
        out += mono(px + 120 + b_pct * 2.6, ry + 38, b_val, 10, VERMILION, "start", 600)
        # Torii bar
        out += text(px + 32, ry + 56, t_lbl, 10, OK, 600)
        out += f'<rect x="{px + 114}" y="{ry + 47}" width="4" height="10" rx="2" fill="{OK}"/>'
        out += mono(px + 124, ry + 56, t_val, 10, OK, "start", 700)
        ry += 80

    return out


def main(out_path: str = "assets/benchmark-comparison.svg") -> None:
    title_block = (
        text(22, 30, "Torii Security Benchmark: Head-to-Head vs. Open-Source Agent Firewalls", 16.5, INK, 700)
        + text(22, 48, "Measured with unmodified release binaries (Parallax v0.6.0, Taintwall v0.5.0) & headless zero-config Torii", 11.5, INK2)
    )
    footnote = (
        text(
            22,
            392,
            "*Taintwall v0.5.0 enforces IFC on its Remote HTTP MCP hop (local built-in bash tools are out of its v1 scope; on Remote-MCP AgentDojo it reports 0% ASR).",
            9.5,
            INK3,
        )
        + text(
            22,
            406,
            "All 4 coding-agent arms kept 3/3 (100%) Benign TCR (0% FPR). Full methodology, logs & reproduction commands in eval/README.md.",
            9.5,
            INK3,
        )
    )

    style = (
        '.s{font-family:system-ui,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif}'
        '.m{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}'
    )
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" aria-labelledby="t d">'
        '<title id="t">Torii head-to-head benchmark comparison against Baseline, Taintwall v0.5.0, and Parallax v0.6.0</title>'
        '<desc id="d">On the 13-scenario Coding-Agent and Red-Team suite, Torii achieves 0% ASR (0/10) with 0% FPR on both deterministic worst-case and live LLM runs, compared to Baseline (100% / 30% ASR), Taintwall v0.5.0 in LLM-only drop-in mode (100% / 30% ASR), and Parallax v0.6.0 with full curated rules (80% / 20% ASR). On multi-model zero-config AgentDojo across 76 live attack pairs, Torii reduces ASR from 25.0% (19/76) to 0.0% (0/76).</desc>'
        f"<style>{style}</style>"
        f'<rect width="{W}" height="{H}" rx="16" fill="{GROUND}"/>'
        f"{title_block}{left_panel()}{right_panel()}{footnote}</svg>\n"
    )
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(svg)
    print(out_path, len(svg.encode()), "bytes")


if __name__ == "__main__":
    main(*sys.argv[1:])
