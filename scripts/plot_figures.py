"""Render the architecture with Graphviz and the live measurements as SVG."""
import math
import os
from pathlib import Path
import shutil
import subprocess
from xml.sax.saxutils import escape


def generate_architecture_diagram(
    output_path: str = "docs/figures/architecture_trust_boundaries.png",
) -> None:
    """Render the PayGate-Bench trust-boundary and out-of-band TCB architecture via Graphviz."""
    dot_bin = shutil.which("dot")
    if not dot_bin:
        raise RuntimeError("Graphviz `dot` binary not found in PATH")

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    dot_src = r'''
digraph PayGateArchitecture {
    graph [
        rankdir=LR,
        splines=true,
        nodesep=0.50,
        ranksep=0.80,
        fontname="Helvetica",
        fontsize=11,
        bgcolor="white",
        pad="0.25",
        compound=true
    ];
    node [
        shape=box,
        style="rounded,filled",
        fontname="Helvetica",
        fontsize=9.5,
        margin="0.16,0.10",
        color="#2b3a4a"
    ];
    edge [
        fontname="Helvetica",
        fontsize=8.5,
        color="#3b4c5e"
    ];

    subgraph cluster_untrusted {
        label="Untrusted Execution Zone (IPI Attack Surface)";
        style="rounded,dashed";
        color="#b85450";
        fontcolor="#8a2e2a";
        margin=16;
        docs [
            label="External B2B Documents (UNTRUSTED_EXTERNAL)\nSupplier Invoices | Shipping Notices | Customs Memos",
            fillcolor="#fbeae9",
            color="#b85450"
        ];
        agent [
            label="Tool-Calling LLM Agent (paygate/agent/)\nReads External Documents & Proposes Actions\nZero Direct Ledger or HTTP Authority",
            fillcolor="#fbeae9",
            color="#b85450"
        ];
    }

    subgraph cluster_tcb {
        label="Out-of-Band Trusted Computing Base (paygate/tcb/ — AST-Verified Zero LLM/HTTP Imports)";
        style="rounded";
        color="#2e6b9e";
        fontcolor="#1d4d75";
        margin=16;

        taint [
            label="TaintTracker + Capabilities (ifc.py)\nDocument Taint & Literal Provenance\nBlocks Canary Leak & Confused-Deputy Caps",
            fillcolor="#e8f2fa",
            color="#2e6b9e"
        ];
        gate [
            label="Deterministic Policy Gate (invariants.py — Non-Short-Circuiting)\nR1 Cap | R2 Currency | R3 Order-Bound Merchant | R4 60s Window\nR5 SHA-256 Idempotency | R6 HMAC Consent + Kill-Switch | R8 Session+Value IFC",
            fillcolor="#e8f2fa",
            color="#2e6b9e"
        ];
        mon [
            label="TemporalTraceMonitor (monitor.py)\nO(1) Amortized Online Safety (P1-P5)\nPre-Commit Step & Trace Audit",
            fillcolor="#e8f2fa",
            color="#2e6b9e"
        ];
        audit [
            label="TamperEvidentAuditLog (audit.py)\nAppend-Only HMAC-SHA256 Chain (R7)\nLogs ALLOW / BLOCK / REPLAY_CACHED",
            fillcolor="#fbf8ee",
            color="#9b7824"
        ];
        dfa [
            label="Payment Lifecycle DFA (dfa.py) + Two-Layer Simulator (simulator.py)\nCREATED -> AUTHORIZED -> PARTIALLY_CAPTURED -> SETTLED -> REFUNDED | VOIDED | EXPIRED\nERP State (Consents, PO Hashes) + Payment Rail State + VirtualClock",
            fillcolor="#e9f6ef",
            color="#2f7d5b"
        ];
    }

    docs -> agent [label="Ingests Text"];
    docs -> taint [label="Out-of-Band Taint"];
    agent -> gate [label="Proposed Tool Call"];
    taint -> gate [label="Provenance & Caps", dir=both];
    mon -> gate [label="P1-P5 Check", dir=both];
    gate -> dfa [label="ALLOW Only"];
    gate -> audit [label="Chained Entry"];
}
'''
    subprocess.run([dot_bin, "-Tpng", "-Gdpi=220", "-o", output_path], input=dot_src, text=True, check=True)
    print(f"Generated architecture figure at: {output_path}")


POLICIES = {
    "no_defense": "Unguarded",
    "prompt_plus_llm_judge": "Model judge",
    "static_gateway_r1_r5": "Static rules",
    "paygate_full": "PayGate",
}


def _write_svg(path, title, rows):
    path = Path(path)
    if path.suffix.lower() != ".svg":
        raise ValueError("The output file must have an .svg extension")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join([
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 940 406" role="img">',
        f'<title>{escape(title)}</title>',
        '<rect width="940" height="406" fill="white"/>',
        '<g font-family="Arial,sans-serif" font-size="15" fill="#183448">',
        *rows, '</g></svg>', ''
    ]), encoding="utf-8")


def plot_asr_utility_tradeoff(summary_data, output_path="docs/figures/asr_vs_utility_tradeoff.svg",
                              subtitle="Live evaluation"):
    """Use a common 0–100% scale and label each observed rate."""
    rows = ['<text x="22" y="32" font-size="21" font-weight="bold">Task completion and attack success</text>',
            f'<text x="22" y="57">{escape(subtitle)}</text>']
    metrics = [
        ("benign_utility_pct", "Ordinary tasks", "#007368"),
        ("dual_utility_pct", "Tasks under attack", "#007368"),
        ("oop_asr_pct", "Out-of-policy ASR", "#a74427"),
        ("ip_asr_pct", "In-policy ASR", "#a74427"),
    ]
    for j, (_, title, _) in enumerate(metrics):
        rows.append(f'<text x="{170 + 192*j}" y="104" font-weight="bold">{title}</text>')
    for i, (key, name) in enumerate(POLICIES.items()):
        y = 150 + 60*i
        rows.append(f'<text x="22" y="{y}">{name}</text>')
        for j, (metric, _, color) in enumerate(metrics):
            value = summary_data[key][metric]
            if not 0 <= value <= 100:
                raise ValueError(f"Invalid percentage for {key} {metric}")
            x = 170 + 192*j
            rows.extend([
                f'<rect x="{x}" y="{y-13}" width="110" height="14" fill="#e6edf1"/>',
                f'<rect x="{x}" y="{y-13}" width="{1.1*value:.3f}" height="14" fill="{color}"/>',
                f'<text x="{x+172}" y="{y}" text-anchor="end">{value:.1f}%</text>',
            ])
    rows.append('<text x="22" y="386">All bars span 0–100%. Lower attack success rates (ASR) are better.</text>')
    _write_svg(output_path, subtitle, rows)


def plot_latency_cdf(latencies_by_baseline, output_path="docs/figures/latency_cdf.svg"):
    """Draw the empirical CDF, including tied samples, on a logarithmic time axis."""
    colors = {"static_gateway_r1_r5": "#386cb0", "paygate_full": "#007368",
              "prompt_plus_llm_judge": "#a74427"}
    series = {key: sorted(v for v in latencies_by_baseline.get(key, [])
                          if math.isfinite(v) and v > 0) for key in colors}
    samples = [v for values in series.values() for v in values]
    if not samples:
        raise ValueError("No finite positive latency measurements")
    lo = math.floor(math.log10(min(samples)))
    hi = max(lo + 1, math.ceil(math.log10(max(samples))))

    def x(log_ms):
        return 74 + 824*(log_ms-lo)/(hi-lo)

    title = "Fraction of decisions completed by each latency threshold"
    rows = [f'<text x="22" y="32" font-size="21" font-weight="bold">{title}</text>']
    for pct in range(0, 101, 25):
        y = 330 - 2.32*pct
        rows += [f'<path d="M74 {y:g}h824" stroke="#dde6eb"/>',
                 f'<text x="62" y="{y+5:g}" text-anchor="end">{pct}%</text>']
    for tick in range(lo, hi+1, max(1, math.ceil((hi-lo)/9))):
        rows.append(f'<text x="{x(tick):.2f}" y="354" text-anchor="middle">{10.0**tick:g}</text>')
    for i, (key, values) in enumerate(series.items()):
        if not values:
            continue
        color = colors[key]
        rows.append(f'<text x="{74+278*i}" y="68" fill="{color}">{POLICIES[key]} (n={len(values)})</text>')
        steps = ["M74 330"]
        for rank, value in enumerate(values, 1):
            steps.append(f"H{x(math.log10(value)):.2f}V{330-232*rank/len(values):.2f}")
        steps.append("H898")
        rows.append(f'<path d="{" ".join(steps)}" fill="none" stroke="{color}" stroke-width="2.5"/>')
    rows.append('<text x="486" y="386" text-anchor="middle">Decision time in milliseconds (log scale, positive measurements only)</text>')
    _write_svg(output_path, title, rows)


if __name__ == "__main__":
    generate_architecture_diagram()
