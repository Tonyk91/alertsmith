from __future__ import annotations

import json

import pytest

from alertsmith.audit import AuditLog
from alertsmith.gate import GateViolation
from alertsmith.server import AlertsmithService


@pytest.fixture
def log(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl")


def test_empty_log_verifies(log):
    assert log.verify() == (True, None)


def test_chain_verifies_after_writes(log):
    for i in range(10):
        log.record(actor="agent", tool="get_alert", capability="read",
                   arguments={"alert_id": f"ALR-{i:04d}"}, outcome="ok")
    ok, err = log.verify()
    assert ok, err


def test_edited_entry_is_detected(log):
    for i in range(5):
        log.record(actor="agent", tool="get_alert", capability="read",
                   arguments={"alert_id": f"ALR-{i:04d}"}, outcome="ok")

    lines = log.path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[2])
    tampered["outcome"] = "REFUSED: covering my tracks"
    lines[2] = json.dumps(tampered, sort_keys=True, separators=(",", ":"))
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, err = log.verify()
    assert not ok
    assert "seq=2" in err


def test_removed_entry_is_detected(log):
    for i in range(5):
        log.record(actor="agent", tool="get_alert", capability="read",
                   arguments={"alert_id": f"ALR-{i:04d}"}, outcome="ok")

    lines = log.path.read_text(encoding="utf-8").splitlines()
    del lines[3]
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, err = log.verify()
    assert not ok
    assert "sequence gap" in err


def test_reordered_entries_are_detected(log):
    for i in range(4):
        log.record(actor="agent", tool="get_alert", capability="read",
                   arguments={"alert_id": f"ALR-{i:04d}"}, outcome="ok")

    lines = log.path.read_text(encoding="utf-8").splitlines()
    lines[1], lines[2] = lines[2], lines[1]
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, err = log.verify()
    assert not ok


def test_refusals_are_recorded(tmp_path):
    """The blocked attempt is the line an incident reviewer needs most."""
    svc = AlertsmithService(audit_path=tmp_path / "audit.jsonl")
    proposal = svc.call("propose_action", action="isolate_host", target="srv-core-01",
                        rationale="test", alert_ids=[])

    with pytest.raises(GateViolation):
        svc.call("isolate_host", actor="agent", proposal_id=proposal["id"])

    refusals = [e for e in svc.audit.entries() if e["outcome"].startswith("REFUSED")]
    assert len(refusals) == 1
    assert refusals[0]["tool"] == "isolate_host"
    assert refusals[0]["actor"] == "agent"
    ok, err = svc.audit.verify()
    assert ok, err


def test_human_decisions_are_recorded(tmp_path):
    svc = AlertsmithService(audit_path=tmp_path / "audit.jsonl")
    proposal = svc.call("propose_action", action="block_ip", target="203.0.113.9",
                        rationale="burst", alert_ids=[])
    svc.approve(proposal["id"], approver="analyst@einride")

    approvals = [e for e in svc.audit.entries() if e["tool"] == "approve"]
    assert len(approvals) == 1
    assert approvals[0]["actor"] == "analyst@einride"
    assert approvals[0]["capability"] == "human"
