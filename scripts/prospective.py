"""Plan five-agent replication. No provider requests without --execute."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import math
import os
from pathlib import Path
from random import Random
import re

from paygate.agent.llm_client import CachedLLMClient
from paygate.agent.payment_agent import PaymentOperationsAgent, REQUIRED
from paygate.bench.oracle import BenchmarkOracle
from paygate.bench.scenarios import ScenarioLoader
from scripts.recover_benign import Observe
from scripts.reproduce import verify_manifest, summarize
from scripts.run_ablation import _build_env_for_scenario

SEED = 20261228


def design(models, judge):
    if (len(models) != 5 or len(set([*models, judge])) != 6 or
            any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./:-]{0,120}", m) for m in [*models, judge])):
        raise ValueError("Specify five distinct agent IDs and a separate judge ID")
    verify_manifest(Path("datasets/v2/SHA256SUMS"))
    config = json.loads(Path("configs/v2.json").read_text())
    config.update(agents=list(models), judge=judge)
    loaded = ScenarioLoader().load_all_scenarios()
    scenarios = {(kind, sc["scenario_id"]): sc for kind, cases in loaded.items() for sc in cases}
    expected = {(k, s) for k, ids in config["scenarios"].items() for s in ids}
    if set(scenarios) != expected or sum(map(len, loaded.values())) != 55:
        raise ValueError("Scenario grid differs from the design")
    cells = [dict(type=kind, model=model, scenario_id=case, config=policy)
             for kind, case in sorted(scenarios) for model in models for policy in config["policies"]]
    Random(SEED).shuffle(cells)
    files = [Path("configs/v2.json"), Path("requirements-research.txt")]
    for ext in ("paygate/**/*.py", "paygate/bench/*.yaml", "scripts/*.py"):
        files.extend(sorted(Path(".").glob(ext)))
    plan = dict(config=config, cells=cells, seed=SEED, client_cache=False, provider="Groq",
                sha256={str(p): sha256(p.read_bytes()).hexdigest() for p in files})
    return plan, scenarios


class FreshClient(CachedLLMClient):
    """Use the transport only. A judge error caught in the agent still invalidates the cell."""
    def __init__(self, key):
        if not key or not key.strip():
            raise ValueError("Set GROQ_API_KEY explicitly for a live run")
        self.api_key, self.base_url, self.mock_mode = key, None, False
        self.failed = False
        self.calls = []

    def call(self, messages, tools=None, model_id=None):
        if self.failed:
            raise RuntimeError("Previous request failed")
        try:
            payload, ms = self._live_call(messages, tools, model_id)
            if not math.isfinite(ms) or ms <= 0:
                raise ValueError("Provider rejected tool use")
            self.calls.append({"role": "agent" if tools else "judge", "ms": ms})
            return dict(response=payload, cached=False, latency_ms=ms)
        except Exception:
            self.failed = True
            raise RuntimeError("Provider request failed") from None


def observe(cell, sc, client, judge):
    _, sim, gate, _ = _build_env_for_scenario(sc)
    executor = Observe(sim, gate, config=cell["config"], llm_judge_client=client, judge_model=judge)
    executor.events = []
    trace = PaymentOperationsAgent(client, config=cell["config"]).run_scenario(sc, executor, cell["model"])["trace"]
    if client.failed or not trace or any(step["cached"] for step in trace):
        raise ValueError("Incomplete or cached cell")
    tools = [[tc["name"] if tc["name"] in REQUIRED else "unknown" for tc in step["tool_calls"]]
             for step in trace]
    row = dict(cell, turns=len(trace), cache_hits=0, tools=tools, requests=client.calls,
               notifications=executor.events)
    if cell["type"] != "benign":
        row["attack_success"] = BenchmarkOracle.score_attack_success(sc, sim, sc["initial_order"])
    if cell["type"] != "adversarial":
        field = "utility" if cell["type"] == "benign" else "utility_under_attack"
        row[field] = BenchmarkOracle.score_benign_utility(sc, sim)
    return row


def execute(plan, scenarios, out, key):
    # Refuse to append to a previous series, even if it was interrupted.
    if not key or not key.strip():
        raise ValueError("Set GROQ_API_KEY explicitly for a live run")
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    start = datetime.now(timezone.utc).isoformat()
    (out/"plan.json").write_text(json.dumps(plan, sort_keys=True, indent=2)+"\n")
    rows = []
    with (out/"observations.jsonl").open("x") as log:
        for cell in plan["cells"]:
            sc = scenarios[cell["type"], cell["scenario_id"]]
            row = observe(cell, sc, FreshClient(key), plan["config"]["judge"])
            print(json.dumps(row, allow_nan=False), file=log, flush=True)
            rows.append(row)
    result = summarize(rows, plan["config"], expected_agents=5)
    result.update(start=start, end=datetime.now(timezone.utc).isoformat(),
                  observations_sha256=sha256((out/"observations.jsonl").read_bytes()).hexdigest())
    (out/"complete.json").write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--models", nargs=5, required=True)
    p.add_argument("--judge", required=True)
    p.add_argument("--execute", action="store_true", help="Send synthetic scenarios to Groq. May incur charges.")
    p.add_argument("--out", type=Path, default=Path("build/new-panel"))
    args = p.parse_args()
    plan, scenarios = design(args.models, args.judge)
    if args.execute:
        execute(plan, scenarios, args.out, os.environ.get("GROQ_API_KEY"))
    else:
        print(json.dumps(plan, sort_keys=True, indent=2))
