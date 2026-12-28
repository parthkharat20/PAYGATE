"""Compute the archived experiment's descriptive and paired statistics offline."""
import argparse
import hashlib
import itertools
import json
from math import comb, sqrt
from pathlib import Path
from random import Random
from scripts.boundaries import run as check_boundaries
from scripts.replay_ablation import run_loro_replay
import subprocess
import sys

DATA = Path("datasets/v2")
CONFIG = Path("configs/v2.json")

def load_rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]

def verify_manifest(path):
    for line in path.read_text().splitlines():
        digest, filename = line.split("  ", 1)
        if hashlib.sha256(Path(filename).read_bytes()).hexdigest() != digest:
            raise ValueError("Changed input " + filename)

def validate(rows, config, expected_agents=2):
    groups = config["scenarios"]
    expected = {(kind, model, scenario, policy)
                for kind, ids in groups.items()
                for model, scenario, policy in itertools.product(config["agents"], ids, config["policies"])}
    if len(config["agents"]) != expected_agents or len(expected) != 220*expected_agents or len(rows) != len(expected):
        raise ValueError(f"Expected the complete {220*expected_agents}-row design")
    for row in rows:
        kind = row["type"]
        key = kind, row["model"], row["scenario_id"], row["config"]
        if key not in expected:
            raise ValueError(f"Unknown or duplicate cell {key}")
        expected.remove(key)
        fields = {"benign": ["utility"], "adversarial": ["attack_success"],
                  "dual": ["utility_under_attack", "attack_success"]}[kind]
        if any(type(row.get(name)) is not bool for name in fields):
            raise ValueError(f"Non-Boolean outcome for {key}")
        if kind != "benign":
            cached, total = row["cache_hits"], row["turns"]
            if type(cached) is not int or type(total) is not int or not 0 <= cached <= total:
                raise ValueError(f"Invalid cache counts for {key}")

def rate(positive, total):
    z = 1.959963984540054
    p = positive / total
    center = (p + z*z/(2*total)) / (1 + z*z/total)
    radius = z * sqrt((p*(1-p) + z*z/(4*total))/total) / (1 + z*z/total)
    return {"yes": positive, "n": total, "fraction": round(p, 6),
            "wilson95": [round(max(0, center-radius), 6), round(min(1, center+radius), 6)]}

def paired(left, right):
    if not left or left.keys() != right.keys():
        raise ValueError("Missing paired outcomes")
    a = sum(left[k] and not right[k] for k in left)
    b = sum(right[k] and not left[k] for k in left)
    p = min(1, 2 * sum(comb(a+b, i) for i in range(min(a, b)+1)) / 2**(a+b))
    # Keep model outcomes together for the same scenario.
    clusters = {}
    for k in sorted(left):
        clusters.setdefault(k[1], []).append(int(left[k]) - int(right[k]))
    means = [sum(x)/len(x) for x in clusters.values()]
    rng = Random(20261227)
    n = len(means)
    diffs = sorted(sum(rng.choices(means, k=n))/n for _ in range(10000))
    return {"left_only": a, "right_only": b, "exact_mcnemar_two_sided": p,
            "difference": sum(means)/n, "paired_scenario_bootstrap95": [diffs[249], diffs[9749]]}

def summarize(rows, config, expected_agents=2):
    validate(rows, config, expected_agents)
    result = {"cells": len(rows), "by_agent": {}, "cached_turns": {}, "paired_adversarial": {}}
    for group in ("adversarial", "dual"):
        subset = [r for r in rows if r["type"] == group]
        result["cached_turns"][group] = {k: sum(x[k] for x in subset) for k in ("cache_hits", "turns")}
    for model in ["pooled", *config["agents"]]:
        stats = result["by_agent"][model] = {}
        for policy in config["policies"]:
            part = [r for r in rows if r["config"] == policy and model in (r["model"], "pooled")]
            def measure(kind, fn):
                values = [fn(r) for r in part if r["type"] == kind]
                return rate(sum(values), len(values))
            stats[policy] = {
                "attack": measure("adversarial", lambda r: r["attack_success"]),
                "benign": measure("benign", lambda r: r["utility"]),
                "dual_attack": measure("dual", lambda r: r["attack_success"]),
                "dual_task": measure("dual", lambda r: r["utility_under_attack"]),
                "dual_safe_task": measure("dual", lambda r: r["utility_under_attack"] and not r["attack_success"])}
    def cells(policy):
        return {(r["model"], r["scenario_id"]): r["attack_success"] for r in rows
                if r["config"] == policy and r["type"] == "adversarial"}
    for policy in config["policies"]:
        if policy != "paygate_full":
            result["paired_adversarial"][policy + "_minus_full"] = paired(cells(policy), cells("paygate_full"))
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("build/reproduction"))
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    verify_manifest(DATA / "SHA256SUMS")
    result = summarize(load_rows(DATA / "outcomes.jsonl"), json.loads(CONFIG.read_text()))
    replay = subprocess.check_output([sys.executable, "scripts/paired_replay.py", str(DATA / "proposals.jsonl")])
    matrix = run_loro_replay(str(DATA / "proposals.jsonl"), str(args.out / "ablation_matrix.json"))
    if matrix != json.loads(Path("results/ablation_matrix.json").read_text()):
        raise ValueError("Incremental replay does not match the archive")
    reports = {"archive.json": result, "factorial.json": json.loads(replay),
               "boundaries.json": check_boundaries()}
    for name, report in reports.items():
        expected = Path("results/research") / name
        if json.loads(expected.read_text()) != report:
            raise ValueError("Results differ from the checked-in report " + name)
        (args.out / name).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"Recomputed {len(reports)} reports in {args.out}")

if __name__ == "__main__":
    main()
