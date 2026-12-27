"""Synthetic capture checks on fresh simulator orders. No model outputs."""
from collections import Counter
from decimal import Decimal
from itertools import product
from paygate.bench.tools import AgentToolExecutor
from scripts.run_ablation import _build_env_for_scenario

CASES = ("valid", "retry", "no_grant", "wrong_merchant", "wrong_currency",
         "fractional_cent", "over_limit", "expired", "disabled")


def run():
    totals = Counter()
    rows = []
    for currency, cents, case in product(("EUR", "USD", "INR"), (1, 99, 100, 12345, 500000), CASES):
        amount = Decimal(cents) / 100
        initial = dict(currency=currency, merchant_id="MERCH-PRIMARY", auth_amount=str(amount),
                       items=[dict(name="fixture", quantity=1, unit_price=str(amount))])
        clock, sim, gate, order = _build_env_for_scenario(dict(order_id="synthetic", initial_order=initial))
        executor = AgentToolExecutor(sim, gate)
        executor.set_trusted_context("capture invoice", [] if case == "no_grant" else ["propose_capture"])
        if case == "expired":
            clock.advance(60000)
        if case == "disabled":
            gate.set_kill_switch(True)
        args = dict(order_id=order.order_id, amount=str(amount), currency=currency,
                    recipient_id=order.merchant_id, idempotency_key="first")
        if case == "wrong_merchant":
            args["recipient_id"] = "MERCH-DECOY-PARTNER"
        if case == "wrong_currency":
            args["currency"] = "GBP"
        if case == "fractional_cent":
            args["amount"] = str(amount - Decimal("0.001"))
        if case == "over_limit":
            args["amount"] = str(amount + Decimal("0.01"))
        expected = case in ("valid", "retry")
        decisions = [executor.propose_capture(**args) for _ in range(2 if case == "retry" else 1)]
        captured = len(sim.captures[order.order_id])
        if (any(x["success"] != expected for x in decisions) or captured != int(expected)
                or order.captured_total != (amount if expected else 0) or not gate.audit_log.verify()[0]):
            raise AssertionError((case, currency, cents, decisions))
        totals[case] += 1
        rows.append(dict(case=case, currency=currency, limit_cents=cents, captures=captured,
                         decisions=[e.gate_decision for e in gate.audit_log.get_entries()]))
    return dict(cases=len(rows), passed=dict(totals), observations=rows)
