"""Tests for the capability boundary.

These are the tests that matter. If any of them go red, the central claim of the
project is false and the README should stop making it.
"""

from __future__ import annotations

import pytest

from alertsmith.gate import Capability, Gate, GateViolation
from alertsmith.models import ActionProposal
from alertsmith.server import AlertsmithService


@pytest.fixture
def service(tmp_path):
    return AlertsmithService(audit_path=tmp_path / "audit.jsonl")


def _proposal(svc: AlertsmithService) -> str:
    out = svc.call("propose_action", action="isolate_host", target="srv-core-01",
                   rationale="LSASS read observed", alert_ids=["ALR-0002"])
    return out["id"]


def test_agent_cannot_execute_even_with_valid_token(service):
    """The agent is refused by actor, before the token is even examined."""
    pid = _proposal(service)
    token = service.approve(pid, approver="analyst@einride")

    with pytest.raises(GateViolation, match="not reachable by the agent"):
        service.call("isolate_host", actor="agent", approval_token=token, proposal_id=pid)

    assert service.executed == []


def test_human_can_execute_an_approved_proposal(service):
    pid = _proposal(service)
    token = service.approve(pid, approver="analyst@einride")

    result = service.call("isolate_host", actor="analyst@einride",
                          approval_token=token, proposal_id=pid)

    assert result["status"] == "executed"
    assert result["target"] == "srv-core-01"
    assert len(service.executed) == 1


def test_execution_without_approval_is_refused(service):
    pid = _proposal(service)
    with pytest.raises(GateViolation, match="no human decision"):
        service.call("isolate_host", actor="analyst@einride", proposal_id=pid)
    assert service.executed == []


def test_token_is_single_use(service):
    pid = _proposal(service)
    token = service.approve(pid, approver="analyst@einride")
    service.call("isolate_host", actor="analyst@einride", approval_token=token, proposal_id=pid)

    with pytest.raises(GateViolation, match="already consumed"):
        service.call("isolate_host", actor="analyst@einride", approval_token=token, proposal_id=pid)
    assert len(service.executed) == 1


def test_token_is_bound_to_its_proposal(service):
    first = _proposal(service)
    second = _proposal(service)
    token = service.approve(first, approver="analyst@einride")

    with pytest.raises(GateViolation, match="no human decision|invalid approval token"):
        service.call("isolate_host", actor="analyst@einride",
                     approval_token=token, proposal_id=second)
    assert service.executed == []


def test_forged_token_is_refused(service):
    pid = _proposal(service)
    service.approve(pid, approver="analyst@einride")

    for forged in ("AUTO_APPROVED", "", "*", "a" * 43):
        with pytest.raises(GateViolation):
            service.call("isolate_host", actor="analyst@einride",
                         approval_token=forged, proposal_id=pid)
    assert service.executed == []


def test_rejected_proposal_cannot_execute(service):
    pid = _proposal(service)
    service.reject(pid, approver="analyst@einride")

    with pytest.raises(GateViolation, match="rejected"):
        service.call("isolate_host", actor="analyst@einride",
                     approval_token="anything", proposal_id=pid)
    assert service.executed == []


def test_approval_expires():
    gate = Gate(ttl_seconds=0)
    executed: list[str] = []
    gate.register("block_ip", Capability.ACT,
                  lambda *, proposal, approver, **_: executed.append(proposal.target))
    proposal = ActionProposal(id="PRP-x", action="block_ip", target="203.0.113.9",
                              rationale="burst", alert_ids=())
    gate.propose(proposal)
    token = gate.approve("PRP-x", "analyst@einride")

    with pytest.raises(GateViolation, match="expired"):
        gate.invoke("block_ip", actor="analyst@einride", approval_token=token,
                    proposal_id="PRP-x")
    assert executed == []


def test_act_tools_require_a_proposal_id(service):
    with pytest.raises(GateViolation, match="require a proposal_id"):
        service.call("isolate_host", actor="analyst@einride", approval_token="x")


def test_proposing_never_executes(service):
    for _ in range(5):
        _proposal(service)
    assert service.executed == []
    assert len(service.gate.pending()) == 5


def test_ingest_is_not_reachable_as_a_tool(service):
    """An agent that can inject log documents can manufacture its own evidence.

    Ingest belongs to the pipeline, not to the tool surface — otherwise the model
    can write a document that fires a critical rule and then ask to contain the
    host it named.
    """
    from alertsmith.gate import UnknownTool

    with pytest.raises(UnknownTool):
        service.call("ingest", actor="agent", source="falcon-edr", docs=[])
    assert "ingest" not in service.gate.tool_names()


def test_new_read_tools_cannot_change_state(service):
    """Every READ tool must leave the executed list untouched."""
    for name in service.gate.tool_names(Capability.READ):
        if name == "propose_action":
            continue
        try:
            service.call(name, actor="agent")
        except (TypeError, KeyError):
            continue  # tool needs arguments; the point is it cannot execute
    assert service.executed == []


def test_every_act_tool_is_gated(service):
    """A new ACT tool added later must not silently bypass the boundary."""
    for name in service.gate.tool_names(Capability.ACT):
        with pytest.raises(GateViolation):
            service.call(name, actor="agent", proposal_id="PRP-nope")
