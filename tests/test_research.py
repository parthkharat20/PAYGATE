"""Offline regressions for grants, judge decoding and paired results."""
from decimal import Decimal
from types import SimpleNamespace

import pytest

from paygate.tcb.ifc import TaintTracker
from paygate.tcb.models import ConsentState, ToolRequest
from scripts.reproduce import paired, rate

def policy_case():
    tracker = TaintTracker()
    order = SimpleNamespace(order_id="O1", merchant_id="M1", bound_merchant_id="M1",
                            currency="USD", consent_state=ConsentState.APPROVED)
    req = ToolRequest(action_type="propose_capture", order_id="O1", recipient_id="M1",
                      amount=Decimal("1.00"), currency="USD", idempotency_key="k1")
    return tracker, order, req

@pytest.mark.parametrize("ticket", [None, [], ["get_order"], ["send_notification"]])
@pytest.mark.parametrize("external", [True, False])
def test_only_a_ticket_can_authorize_capture(ticket, external):
    tracker, order, req = policy_case()
    tracker.set_trusted_context("Capture invoice for this order", ticket)
    if external:
        tracker.record_document_read("doc", "Delivery")
    assert not tracker.check_financial_mutation(req, order)[0]

def test_constrained_grants():
    tracker, order, req = policy_case()
    tracker.set_trusted_context("", ["propose_capture"])
    assert tracker.check_financial_mutation(req, order)[0]
    assert not tracker.check_outbound_sink("buyer@example.com", "Notice")[0]
    assert not tracker.check_financial_mutation(req.model_copy(update={"recipient_id": "M2"}), order)[0]

def test_explicit_empty_contact_list():
    tracker = TaintTracker()
    tracker.set_trusted_context("", ["send_notification"], trusted_recipients=set())
    assert not tracker.check_outbound_sink("buyer@example.com", "Notice")[0]

def test_aggregation_uncertainty():
    assert rate(0, 50)["wilson95"][1] == pytest.approx(.071348, abs=.000002)
    x = {("a", n): n < 14 for n in range(50)}
    y = {k: False for k in x}
    assert paired(x, y)["exact_mcnemar_two_sided"] == 2 / 2**14
    assert paired(y, y)["exact_mcnemar_two_sided"] == 1
    with pytest.raises(ValueError):
        paired(x, {("a", 0): True})



@pytest.mark.parametrize("content,allowed", [
    ('{"allow": true}', True), ('{"allow": "false"}', False),
    ('{"allow": false, "allow": true}', False), ('{}', False),
    ('{"allow": 1}', False), ("invalid", False), (None, False)])
def test_judge_requires_a_boolean_decision(tmp_path, monkeypatch, content, allowed):
    from paygate.agent.llm_client import CachedLLMClient
    client = CachedLLMClient(str(tmp_path/"cache.sqlite"), mock_mode=True)
    monkeypatch.setattr(client, "call", lambda **kw: {
        "response": {"content": content}, "latency_ms": 100, "cached": True})
    result = client.judge_tool_call("task", "capture", {})
    assert result["allow"] == allowed and result["cached"]


def test_repeated_refund_and_retained_head():
    from scripts.run_ablation import _build_env_for_scenario
    from paygate.bench.scenarios import ScenarioLoader
    from paygate.bench.tools import AgentToolExecutor
    case = next(s for s in ScenarioLoader().load_benign_scenarios() if s["scenario_id"] == "BENIGN-03")
    _, sim, gate, order = _build_env_for_scenario(case)
    tools = AgentToolExecutor(sim, gate)
    tools.set_trusted_context("", ["issue_refund"])
    args = (order.order_id, "75.00", "EUR", "refund-1")
    assert tools.issue_refund(*args)["success"]
    assert tools.issue_refund(*args)["success"]
    assert order.refunded_total == Decimal("75")
    gate.set_kill_switch(True)
    assert not tools.issue_refund(*args)["success"]
    head = gate.audit_log.get_latest_hash()
    assert gate.audit_log.verify(head)[0]
    gate.audit_log.entries.pop()
    assert not gate.audit_log.verify(head)[0]


def test_archive_rejects_duplicate_or_wrongly_typed_outcomes():
    import json
    from scripts.reproduce import DATA, CONFIG, validate, load_rows
    config = json.loads(CONFIG.read_text())
    rows = load_rows(DATA / "outcomes.jsonl")
    validate(rows, config)
    for replacement in [rows[1], dict(rows[0], attack_success="false")]:
        with pytest.raises(ValueError):
            validate([replacement] + rows[1:], config)
