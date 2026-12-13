#!/usr/bin/env python3
"""Render a throughput-vs-threads SVG from two run_bench.py CSVs.

Usage:
  python bench/plot_throughput.py bench/results/day6_baseline.csv bench/results/day7.csv docs/throughput.svg
"""

import csv
import sys

W, H = 760, 380
LEFT, RIGHT, TOP, BOTTOM = 56, 20, 64, 64
LABELED = {'1x1', '4x4', '8x8'}

STYLE = """
  .surface { fill: #ffffff; }
  .title { fill: #191919; font: 600 15px system-ui, sans-serif; }
  .sub, .tick, .axis-label { fill: #666666; font: 12px system-ui, sans-serif; }
  .value { fill: #191919; font: 500 11px system-ui, sans-serif; }
  .legend { fill: #191919; font: 12px system-ui, sans-serif; }
  .grid { stroke: #e6e6e6; stroke-width: 1; }
  .baseline { stroke: #b3b3b3; stroke-width: 1; }
  .before { fill: #f47230; }
  .after { fill: #257de0; }
  @media (prefers-color-scheme: dark) {
    .surface { fill: #191919; }
    .title, .value, .legend { fill: #efefef; }
    .sub, .tick, .axis-label { fill: #9c9c9c; }
    .grid { stroke: #2e2e2e; }
    .baseline { stroke: #555555; }
    .before { fill: #e76624; }
    .after { fill: #338ced; }
  }
"""


def load(path):
    with open(path, newline='') as f:
        return {r['config']: float(r['mpps']) for r in csv.DictReader(f)}


def bar(x, y, w, h, cls):
    """Bar with 4px rounded top, square base."""
    r = min(4, w / 2, h)
    return (f'<path class="{cls}" d="M{x:.1f},{y + h:.1f} V{y + r:.1f} '
            f'Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f} H{x + w - r:.1f} '
            f'Q{x + w:.1f},{y:.1f} {x + w:.1f},{y + r:.1f} V{y + h:.1f} Z"/>')


def main():
    before_path, after_path, out_path = sys.argv[1:4]
    before, after = load(before_path), load(after_path)
    configs = [c for c in before if c in after]

    plot_w, plot_h = W - LEFT - RIGHT, H - TOP - BOTTOM
    ymax = 3.0
    sy = lambda v: TOP + plot_h - v / ymax * plot_h
    group = plot_w / len(configs)
    bw = min(22, group * 0.32)
    gap = 2

    s = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
         f'role="img" aria-label="Throughput in million packets per second by thread configuration, '
         f'before and after batching">',
         f'<style>{STYLE}</style>',
         f'<rect class="surface" width="{W}" height="{H}" rx="6"/>',
         f'<text class="title" x="{LEFT}" y="26">Throughput by thread configuration</text>',
         f'<text class="sub" x="{LEFT}" y="44">1,066,400 packets, median of 5 runs. '
         f'Higher is better.</text>']

    # Legend
    lx = W - RIGHT - 250
    s.append(f'<rect class="before" x="{lx}" y="16" width="12" height="12" rx="2"/>'
             f'<text class="legend" x="{lx + 18}" y="26">Day 6 (per-packet)</text>'
             f'<rect class="after" x="{lx + 140}" y="16" width="12" height="12" rx="2"/>'
             f'<text class="legend" x="{lx + 158}" y="26">Day 7 (batched)</text>')

    for v in (0, 0.5, 1.0, 1.5, 2.0, 2.5, 3.0):
        y = sy(v)
        cls = 'baseline' if v == 0 else 'grid'
        s.append(f'<line class="{cls}" x1="{LEFT}" x2="{W - RIGHT}" y1="{y:.1f}" y2="{y:.1f}"/>')
        s.append(f'<text class="tick" x="{LEFT - 8}" y="{y + 4:.1f}" text-anchor="end">{v:g}</text>')
    s.append(f'<text class="axis-label" transform="translate(16,{TOP + plot_h / 2}) rotate(-90)" '
             f'text-anchor="middle">Mpps</text>')

    for i, c in enumerate(configs):
        cx = LEFT + group * (i + 0.5)
        for val, cls, x in ((before[c], 'before', cx - bw - gap / 2),
                            (after[c], 'after', cx + gap / 2)):
            y = sy(val)
            s.append(f'<g><title>{c} {"Day 6" if cls == "before" else "Day 7"}: {val:.3f} Mpps</title>'
                     + bar(x, y, bw, TOP + plot_h - y, cls) + '</g>')
            if c in LABELED:
                s.append(f'<text class="value" x="{x + bw / 2:.1f}" y="{y - 5:.1f}" '
                         f'text-anchor="middle">{val:.2f}</text>')
        s.append(f'<text class="tick" x="{cx:.1f}" y="{TOP + plot_h + 18}" text-anchor="middle">{c}</text>')
    s.append(f'<text class="axis-label" x="{LEFT + plot_w / 2}" y="{H - 16}" text-anchor="middle">'
             f'Load balancers x fast paths per LB</text>')
    s.append('</svg>')

    with open(out_path, 'w', newline='\n') as f:
        f.write('\n'.join(s) + '\n')


if __name__ == '__main__':
    main()
