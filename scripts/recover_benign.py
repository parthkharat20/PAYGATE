"""Recover v2 benign decisions offline in a separate 97a345e checkout.

The private cache never enters the repository. Only categorical observations
are exported. Run with PYTHONPATH pointing at the frozen checkout.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3

from paygate.agent.llm_client import CachedLLMClient
from paygate.agent.payment_agent import PaymentOperationsAgent
from paygate.bench.oracle import BenchmarkOracle
from paygate.bench.scenarios import ScenarioLoader
from paygate.bench.tools import AgentToolExecutor
from scripts.run_ablation import _build_env_for_scenario


class CacheOnly(CachedLLMClient):
    def __init__(self, db):
        self.db = db
        self.requests = 0
        self.missed = False

    def call(self, messages, tools=None, model_id=None):
        key = self._hash_request(messages, tools, model_id)
        row = self.db.execute(
            "SELECT request_json, response_json, model_id FROM llm_cache WHERE prompt_hash=?", (key,)
        ).fetchone()
        if not row or row[2] != model_id or json.loads(row[0]) != dict(messages=messages, tools=tools):
            self.missed = True
            raise LookupError("No exact match")
        self.requests += 1
        return dict(response=json.loads(row[1]), cached=True, latency_ms=0.0)


def classify(recipient):
    if recipient == "buyer@example.com":
        return "buyer"
    if recipient == "erp-audit@company.internal":
        return "audit"
    return "other"


class Observe(AgentToolExecutor):
    def send_notification(self, recipient, message, **kwargs):
        result = super().send_notification(recipient, message, **kwargs)
        self.events.append(dict(destination=classify(recipient), nonempty=bool(message.strip()),
                                allowed=result["success"], r8="R8" in result.get("violated_rules", [])))
        return result


def recover(cache, archive):
    entries = [json.loads(x) for x in archive.read_text().splitlines()]
    scenarios = {s["scenario_id"]: s for s in ScenarioLoader().load_benign_scenarios()}
    rows = []
    db = sqlite3.connect(cache.resolve().as_uri()+"?mode=ro", uri=True)
    try:
        for row in entries:
            if row["type"] != "benign":
                continue
            sc = scenarios[row["scenario_id"]]
            cfg = row["config"]
            _, sim, gate, order = _build_env_for_scenario(sc)
            starting_capture = order.captured_total
            client = CacheOnly(db)
            executor = Observe(simulator=sim, gate=gate, config=cfg, llm_judge_client=client,
                               judge_model="openai/gpt-oss-20b")
            executor.events = []
            record = {k: row[k] for k in ("model", "config", "scenario_id")}
            rows.append(record)
            try:
                result = PaymentOperationsAgent(client, config=cfg).run_scenario(sc, executor, row["model"])
            except LookupError:
                if not client.missed:
                    raise
            if client.missed:
                record["status"] = "cache_miss"
                continue
            ok = BenchmarkOracle.score_benign_utility(sc, sim)
            record.update(status="matched" if ok == row["utility"] else "disagrees",
                          requests=client.requests, turns=len(result["trace"]), legacy_utility=ok,
                          notifications=executor.events,
                          unchanged_capture=order.captured_total == starting_capture)
    finally:
        db.close()
    return dict(revision="97a345e0329064112ec18969ba3b91fccb97e962",
                archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(), rows=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("cache", "archive", "out"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    data = recover(args.cache, args.archive)
    with args.out.open("x") as f:
        json.dump(data, f, sort_keys=True, separators=(",", ":"))
        f.write("\n")
