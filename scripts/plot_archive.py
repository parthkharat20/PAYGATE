"""Render a deterministic SVG directly from archived counts and Wilson intervals."""
import json
from pathlib import Path
import sys


def plot(report):
    rows = report["by_agent"]["pooled"]
    names = {"no_defense": "Unguarded", "static_gateway_r1_r5": "Static rules",
             "prompt_plus_llm_judge": "Model judge", "paygate_full": "PayGate"}
    svg = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 850 292" role="img">',
           '<title>Archived rates by policy, 50 pairs per panel</title>',
           '<rect width="850" height="292" fill="#ffffff"/>',
           '<g font-family="Arial,sans-serif" font-size="15" fill="#1e3444">']
    for i, name in enumerate(names.values()):
        svg.append(f'<text x="19" y="{80+41*i}">{name}</text>')
    for field, title, origin, low, high, color in [
        ("attack", "Adverse outcomes", 160, 0, 50, "#a74427"),
        ("benign", "Benign tasks completed", 526, 80, 100, "#007368")]:
        def x(rate):
            return round(origin + 225 * (100*rate-low)/(high-low), 2)
        svg.append(f'<text x="{origin}" y="29" font-size="17" font-weight="bold">{title}</text>')
        for tick in range(low, high+1, (high-low)//5):
            a = x(tick/100)
            svg.append(f'<path d="M{a} 50v164" stroke="#e2e8ec"/>')
            svg.append(f'<text x="{a}" y="234" text-anchor="middle" font-size="13">{tick}%</text>')
        for i, label in enumerate(names):
            m = rows[label][field]
            left, right = map(x, m["wilson95"])
            center, y = x(m["fraction"]), 75+41*i
            if not origin <= left <= center <= right <= origin+225:
                raise ValueError(m)
            svg.extend([f'<path d="M{left} {y}H{right} M{left} {y-5}v10 M{right} {y-5}v10" stroke="{color}" stroke-width="2"/>',
                        f'<circle cx="{center}" cy="{y}" r="5" fill="{color}"/>',
                        f'<text x="{origin+249}" y="{y+5}">{m["yes"]}/{m["n"]}</text>'])
    svg += ['<text x="19" y="273" fill="#4f6170" font-size="14">Points show observed rates. Lines show 95% Wilson intervals. The panels use different scales.</text>', '</g></svg>']
    return "\n".join(svg) + "\n"


if __name__ == "__main__":
    directory = Path(sys.argv[1]) if len(sys.argv)>1 else Path("build/reproduction")
    (directory / "outcomes.svg").write_text(plot(json.loads((directory/"archive.json").read_text())))
