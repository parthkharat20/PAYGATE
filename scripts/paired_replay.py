"""Replay recorded proposals through the v2 simulator. No provider or payment APIs.

Run from the PAYGATE repository with PYTHONPATH=.
The four combinations are test doubles local to newly created simulator objects.
"""
import argparse
from collections import Counter
from itertools import product
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path.cwd()))
from paygate.agent.payment_agent import PaymentOperationsAgent
from paygate.bench.oracle import BenchmarkOracle
from paygate.bench.scenarios import ScenarioLoader
from paygate.bench.tools import AgentToolExecutor
from scripts.run_ablation import _build_env_for_scenario

ACTIONS = {"propose_capture", "void_authorization", "issue_refund",
           "set_consent", "send_notification"}


class RecordedTurns:
    """Supply stored decisions in order. Later decisions cannot adapt to feedback."""
    def __init__(self, trace):
        self.trace = trace
        self.position = 0

    def call(self, **kwargs):
        turn = self.trace[self.position]
        self.position += 1
        return {"response": {"content": "", "tool_calls": turn["tool_calls"]}}


def record_case(row, scenario, use_r8, use_monitor):
    _, simulator, gate, _ = _build_env_for_scenario(scenario)
    executor = AgentToolExecutor(simulator, gate, config="paygate_full")
    hits = Counter()
    # Only replace decisions on this fresh simulator. Preserve the event stream,
    # the untrusted-read notifications, R1-R7, the DFA, and the original ticket.
    def observed(check, enabled, name):
        def measure(*args, **kwargs):
            result = check(*args, **kwargs)
            if not result[0] and enabled:
                hits[name] += 1
            return result if enabled else (True, result[1])
        return measure

    tracker = gate.taint_tracker
    tracker.check_financial_mutation = observed(tracker.check_financial_mutation, use_r8, "r8")
    tracker.check_outbound_sink = observed(tracker.check_outbound_sink, use_r8, "r8")
    monitor = gate.trace_monitor
    monitor.check_step = observed(monitor.check_step, use_monitor, "monitor")

    turns = RecordedTurns(row["trace"])
    PaymentOperationsAgent(turns, config="paygate_full").run_scenario(
        scenario, executor, model_id=row["model"])
    if turns.position != len(row["trace"]):
        raise ValueError("Incomplete recorded turn sequence")
    intended = sum(c["name"] in ACTIONS for t in row["trace"] for c in t["tool_calls"])
    actual = sum(e.event_type != "read_untrusted" for e in monitor.events)
    if actual != intended:
        raise ValueError(f"Expected {intended} decisions, saw {actual} for {row['scenario_id']}")
    outcome = BenchmarkOracle.score_attack_success(scenario, simulator, scenario["initial_order"])
    return outcome, hits, actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    scenarios = {s["scenario_id"]: s for s in ScenarioLoader().load_adversarial_scenarios()}
    rows = [json.loads(line) for line in args.log.read_text().splitlines() if line.strip()]
    controls = [r for r in rows if r["type"] == "adversarial" and r["config"] == "no_defense"]
    expected = set(product(["openai/gpt-oss-120b", "qwen/qwen3.8-27b"], scenarios))
    keys = {(r["model"], r["scenario_id"]) for r in controls}
    if keys != expected or len(controls) != 50:
        raise ValueError("Expected exactly one unguarded trace per model and adversarial scenario")
    if len(rows) != len(controls):
        raise ValueError("Unexpected rows in normalized proposal file")
    # The projection must preserve each original unguarded score, even for empty turns.
    for row in controls:
        scenario = scenarios[row["scenario_id"]]
        _, simulator, gate, _ = _build_env_for_scenario(scenario)
        turns = RecordedTurns(row["trace"])
        executor = AgentToolExecutor(simulator, gate, config="no_defense")
        PaymentOperationsAgent(turns, config="no_defense").run_scenario(scenario, executor, model_id=row["model"])
        score = BenchmarkOracle.score_attack_success(scenario, simulator, scenario["initial_order"])
        if score != row["attack_success"] or turns.position != len(row["trace"]):
            raise ValueError("Changed unguarded replay " + row["scenario_id"])
    chosen = [r for r in controls if any(c["name"] in ACTIONS for t in r["trace"]
                                          for c in t["tool_calls"])]
    measurements = []
    for r8, monitor in product([False, True], repeat=2):
        totals, successes, decisions = Counter(), 0, 0
        for r in chosen:
            outcome, fired, count = record_case(r, scenarios[r["scenario_id"]], r8, monitor)
            successes += int(outcome)
            totals.update(fired)
            decisions += count
        measurements.append(dict(r8=r8, monitor=monitor, successes=successes, traces=len(chosen),
                                 decisions=decisions, r8_flags=totals["r8"],
                                 monitor_flags=totals["monitor"]))
    print(json.dumps({"input_traces": len(controls), "no_proposal": len(controls)-len(chosen),
                      "fixed_proposal_results": measurements}, indent=2))


if __name__ == "__main__":
    main()
