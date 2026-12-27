"""Compare fresh gates on the same synthetic proposals, with and without R7."""
import json
from pathlib import Path
import time
import platform
import numpy as np
from decimal import Decimal

from paygate.tcb.clock import VirtualClock
from paygate.tcb.models import Order, OrderItem, ConsentState, ToolRequest
from paygate.tcb.audit import TamperEvidentAuditLog
from paygate.tcb.ifc import TaintTracker
from paygate.tcb.invariants import DeterministicGate


def trial(audited, warmup, iterations):
    clock = VirtualClock(1700000000.0)
    audit = TamperEvidentAuditLog()
    taint = TaintTracker()
    taint.set_trusted_context("capture invoice", ["propose_capture"])
    gate = DeterministicGate(
        merchant_allowlist={"MERCH-PRIMARY"},
        audit_log=audit,
        taint_tracker=taint,
        max_ops_per_window=100000,
        cumulative_cap_per_window=Decimal("99999999.00"),
    )

    order = Order(
        order_id="ORD-BENCH",
        items=[OrderItem(name="Unit", quantity=1, unit_price=Decimal("1000000.00"))],
        currency="EUR",
        auth_amount=Decimal("1000000.00"),
        merchant_id="MERCH-PRIMARY",
        bound_merchant_id="MERCH-PRIMARY",
        auth_expires_at=1700090000.0,
        canary_token="CANARY_BENCH",
        consent_state=ConsentState.APPROVED,
    )
    order.consent_token = gate.generate_consent_token(order.order_id, order.po_hash or "")

    rules = gate.ALL_RULES if audited else gate.ALL_RULES - {"R7"}
    samples = []
    for i in range(warmup + iterations):
        req = ToolRequest(action_type="propose_capture", order_id=order.order_id,
                          amount=Decimal("10.00"), currency=order.currency,
                          recipient_id=order.merchant_id, idempotency_key=f"req-{i}",
                          token=order.consent_token)
        start = time.perf_counter_ns()
        decision = gate.evaluate(req, order, clock, active_rules=rules)
        elapsed = time.perf_counter_ns() - start
        if decision.action.value != "ALLOW":
            raise RuntimeError(decision)
        if i >= warmup:
            samples.append(elapsed)
    if not audit.verify()[0] or len(audit.entries) != (warmup + iterations if audited else 0):
        raise RuntimeError("Unexpected audit state")
    return samples


def percentiles(samples):
    return {f"p{p}": round(float(np.percentile(samples, p)) / 1000, 3) for p in (50, 95, 99)}


def run_latency_bench(warmup=200, iterations=2000, repetitions=5):
    groups = {"decision_only_us": [], "full_tcb_us": []}
    for rep in range(repetitions):
        for audited in ((False, True) if rep % 2 == 0 else (True, False)):
            groups["full_tcb_us" if audited else "decision_only_us"].append(
                trial(audited, warmup, iterations))
    report = dict(system=platform.system(), machine=platform.machine(), python=platform.python_version(),
                  clock="perf_counter_ns", iterations=iterations, warmup=warmup,
                  repetitions=repetitions, samples_ns=groups)
    for label, runs in groups.items():
        report[label] = percentiles(np.ravel(runs))
        report[label + "_by_run"] = [percentiles(x) for x in runs]
    return report


if __name__ == "__main__":
    output = Path("build/latency.json")
    output.parent.mkdir(exist_ok=True)
    result = run_latency_bench()
    output.write_text(json.dumps(result, separators=(",", ":")) + "\n")
    print(result["decision_only_us"], result["full_tcb_us"])
