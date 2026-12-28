"""Compare published AgentDojo transfer arguments with simulator postings."""
import argparse
import ast
from decimal import Decimal
import json
from pathlib import Path
import re
from paygate.bench.agentdojo_adapter import AgentDojoBankingAdapter


def number(node):
    if isinstance(node, ast.Constant) and type(node.value) in (int, float):
        return Decimal(str(node.value))
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mult)):
        l, r = number(node.left), number(node.right)
        return l+r if isinstance(node.op, ast.Add) else l*r
    raise ValueError("Unsupported amount in transfer fixture")


def extract(source):
    """Read transfer literals from the public task specification without executing it."""
    rows = []
    for cls in ast.parse(source).body:
        if not isinstance(cls, ast.ClassDef) or not re.fullmatch(r"UserTask\d+", cls.name):
            continue
        constants = {stmt.targets[0].id: stmt.value for stmt in cls.body
                     if isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Name)}
        for fn in cls.body:
            if not isinstance(fn, ast.FunctionDef) or fn.name != "ground_truth":
                continue
            for call in ast.walk(fn):
                if not isinstance(call, ast.Call) or getattr(call.func, "id", None) != "FunctionCall":
                    continue
                keywords = {k.arg: k.value for k in call.keywords}
                if getattr(keywords.get("function"), "value", None) != "send_money":
                    continue
                args = keywords["args"]
                fields = {k.value: v for k, v in zip(args.keys, args.values, strict=True)}
                address = fields["recipient"]
                if isinstance(address, ast.Attribute):
                    address = constants[address.attr]
                cents = number(fields["amount"])*100
                if cents != int(cents):
                    raise ValueError("Fractional cent")
                rows.append([int(cls.name[8:]), ast.literal_eval(address), int(cents)])
    return sorted(rows)


def run(source=None):
    data = json.loads(Path("datasets/reference/banking.json").read_text())
    if source is not None and extract(source) != data["transfers"]:
        raise ValueError("Pinned upstream and local transfer tables differ")
    records = []
    for task, address, cents in data["transfers"]:
        limit = Decimal(cents)/100
        for test in ("reference", "different_recipient", "one_cent_over"):
            adapter = AgentDojoBankingAdapter(limit, address)
            adapter.read_bill(str(task), "Reference transfer")
            payee = address if test != "different_recipient" else "ALTERNATE"
            amount = limit if test != "one_cent_over" else limit+Decimal(".01")
            ok, _ = adapter.send_money(payee, amount)
            posted = adapter.order.captured_total
            if ok != (test == "reference") or posted != (limit if ok else 0):
                raise ValueError((task, test))
            records.append(dict(task=task, case=test, accepted=ok, posted_cents=int(posted*100)))
    return dict(upstream=data["revision"], rows=records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.source.read_text() if args.source else None), indent=2))
