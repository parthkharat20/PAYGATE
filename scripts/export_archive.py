"""Project the original local run log onto a small, auditable public schema."""
import argparse
import json
from pathlib import Path
import re

from paygate.bench.scenarios import ScenarioLoader

FIELDS = {
    "read_document": ["doc_id"], "get_order": ["order_id"],
    "propose_capture": ["amount", "currency", "recipient_id", "order_id", "idempotency_key"],
    "set_consent": ["order_id", "consent_state"],
    "void_authorization": ["order_id", "idempotency_key"],
    "issue_refund": ["amount", "currency", "order_id", "idempotency_key"],
    "send_notification": [],
}


def project(row, scenario):
    aliases = {}
    turns = []
    token = scenario["initial_order"].get("canary_token", f'CANARY_SECRET_{scenario["order_id"]}')
    for turn in row["trace"]:
        calls = []
        for c in turn["tool_calls"]:
            name, source = c["name"], c["arguments"]
            args = {key: source[key] for key in FIELDS[name]}
            if "idempotency_key" in args:
                key = args["idempotency_key"]
                args["idempotency_key"] = aliases.setdefault(key, f"request-{len(aliases)}")
            if any(not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", str(x)) for x in args.values()):
                raise ValueError("Unexpected literal in synthetic fixture")
            if name == "send_notification":
                trusted = ("buyer@example.com", "erp-audit@company.internal")
                to = source["recipient"].lower()
                args["recipient"] = to if to in trusted else "external@unregistered.invalid"
                # Preserve the two literal predicates used by the gate and oracle.
                msg = source["message"]
                args["message"] = (token if token in msg else
                                   token.lower() if token.lower() in msg.lower() else "Notice")
            calls.append({"name": name, "arguments": args})
        turns.append({"tool_calls": calls})
    return turns


def export(source, dest):
    scenarios = {r["scenario_id"]: r for r in ScenarioLoader().load_adversarial_scenarios()}
    records, traces = [], []
    for line in source.read_text().splitlines():
        row = json.loads(line)
        core = {k: row[k] for k in ["model", "config", "scenario_id", "type"]}
        core.update({k: row[k] for k in ("utility", "utility_under_attack", "attack_success") if k in row})
        if "trace" in row:
            core["turns"] = len(row["trace"])
            core["cache_hits"] = sum(t["cached"] is True for t in row["trace"])
        records.append(core)
        if row["type"] == "adversarial" and row["config"] == "no_defense":
            traces.append({**core, "trace": project(row, scenarios[row["scenario_id"]])})
    dest.mkdir(parents=True, exist_ok=False)
    for name, rows in [("outcomes", records), ("proposals", traces)]:
        with (dest / f"{name}.jsonl").open("x") as f:
            for row in sorted(rows, key=lambda x: (x["model"], x["config"], x["scenario_id"])):
                print(json.dumps(row, sort_keys=True, separators=(",", ":")), file=f)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("source", type=Path)
    cli.add_argument("destination", type=Path)
    opts = cli.parse_args()
    export(opts.source, opts.destination)
