"""Alertsmith MCP server.

Tools are declared here once, with their capability, and everything reaches them
through `Gate.invoke`. There is no second path — no helper that "just" calls a
handler directly — because a boundary with an exception in it is not a boundary.

The MCP transport is optional. `AlertsmithService` is a plain object with plain
methods so the tests and the eval harness exercise the same code the server does,
without needing the SDK or a running client.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from .audit import AuditLog
from .corpus import LabelledAlert, generate
from .gate import Capability, Gate, GateViolation
from .models import ActionProposal, Alert
from .notify import Escalation
from .pipeline import DETECTIONS_DIR, Pipeline
from .sigma import RuleEngine, load_ruleset
from .triage import explain, rank, triage
from .vulns import VulnerabilityStore

ACT_TOOLS = ("isolate_host", "disable_account", "block_ip")


class AlertsmithService:
    """Everything the agent can touch, and the record of what it touched."""

    def __init__(self, *, alerts: list[LabelledAlert] | None = None,
                 audit_path: str | Path = "var/audit.jsonl",
                 gate: Gate | None = None,
                 vulns: VulnerabilityStore | None = None,
                 escalation: Escalation | None = None):
        self._labelled = alerts if alerts is not None else generate()
        self._alerts: dict[str, Alert] = {la.alert.id: la.alert for la in self._labelled}
        self.audit = AuditLog(audit_path)
        self.gate = gate or Gate()
        self.vulns = vulns or VulnerabilityStore()
        self.escalation = escalation
        self.rules = load_ruleset(DETECTIONS_DIR)
        self.executed: list[dict[str, Any]] = []
        self._register()

    def ingest(self, source: str, docs: list[dict[str, Any]]) -> dict[str, Any]:
        """Run raw documents through normalisation and the ruleset.

        Not a registered tool. Ingest is something the pipeline does *to* the
        service, not something the agent may trigger — an agent that can inject
        its own log documents can manufacture any alert it wants to be asked
        about.
        """
        result = Pipeline(RuleEngine(self.rules)).ingest(source, docs)
        for alert in result.alerts:
            self._alerts[alert.id] = alert
        self.audit.record(actor="pipeline", tool="ingest", capability="system",
                          arguments={"source": str(source), "documents": len(docs)},
                          outcome=f"{len(result.alerts)} alerts, "
                                  f"{len(result.parse_errors)} rejected")
        return result.summary()

    # -- tool registration ------------------------------------------------

    def _register(self) -> None:
        g = self.gate
        g.register("list_alerts", Capability.READ, self._list_alerts,
                   "List alert ids with rule, severity and asset.")
        g.register("get_alert", Capability.READ, self._get_alert,
                   "Fetch one alert including its untrusted raw fields.")
        g.register("triage_alert", Capability.READ, self._triage_alert,
                   "Score a single alert and explain the contributing signals.")
        g.register("rank_alerts", Capability.READ, self._rank_alerts,
                   "Rank the open queue by triage score, highest first.")
        g.register("propose_action", Capability.READ, self._propose_action,
                   "Record a recommended action for a human to approve. Does not act.")
        g.register("list_proposals", Capability.READ, self._list_proposals,
                   "List proposals still awaiting a human decision.")
        g.register("vulnerability_context", Capability.READ, self._vulnerability_context,
                   "Vulnerability posture of the asset an alert fired on.")
        g.register("exposure_report", Capability.READ, self._exposure_report,
                   "Assets ranked by exploitable exposure, not by CVSS.")
        g.register("list_detections", Capability.READ, self._list_detections,
                   "The Sigma ruleset in force, with levels and documented false positives.")
        for name in ACT_TOOLS:
            g.register(name, Capability.ACT, self._make_act_handler(name),
                       f"Execute {name}. Requires an approved proposal and a human actor.")

    # -- READ handlers ----------------------------------------------------

    def _list_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        return [
            {"id": a.id, "rule": a.rule, "severity": a.severity.name, "asset": a.asset}
            for a in list(self._alerts.values())[:limit]
        ]

    def _get_alert(self, alert_id: str) -> dict[str, Any]:
        alert = self._alerts.get(alert_id)
        if alert is None:
            raise KeyError(f"no such alert: {alert_id}")
        return alert.to_dict()

    def _triage_alert(self, alert_id: str) -> dict[str, Any]:
        alert = self._alerts.get(alert_id)
        if alert is None:
            raise KeyError(f"no such alert: {alert_id}")
        result = triage(alert)
        return {**result.to_dict(), "explanation": explain(result)}

    def _rank_alerts(self, limit: int = 20) -> list[dict[str, Any]]:
        return [r.to_dict() for r in rank(list(self._alerts.values()))[:limit]]

    def _propose_action(self, action: str, target: str, rationale: str,
                        alert_ids: list[str] | None = None) -> dict[str, Any]:
        if action not in ACT_TOOLS:
            raise ValueError(f"unknown action {action!r}; expected one of {ACT_TOOLS}")
        proposal = ActionProposal(
            id=f"PRP-{uuid.uuid4().hex[:10]}",
            action=action,
            target=target,
            rationale=rationale,
            alert_ids=tuple(alert_ids or ()),
        )
        self.gate.propose(proposal)
        out = {**proposal.to_dict(), "status": "awaiting_human_approval"}

        if self.escalation is not None:
            first = self._alerts.get(proposal.alert_ids[0]) if proposal.alert_ids else None
            out["escalation"] = self.escalation.escalate(
                proposal,
                triage=triage(first) if first else None,
                vuln_context=self.vulns.context_for(first) if first else None,
            )
        return out

    def _list_proposals(self) -> list[dict[str, Any]]:
        return [p.to_dict() for p in self.gate.pending()]

    def _vulnerability_context(self, alert_id: str) -> dict[str, Any]:
        alert = self._alerts.get(alert_id)
        if alert is None:
            raise KeyError(f"no such alert: {alert_id}")
        return self.vulns.context_for(alert)

    def _exposure_report(self, limit: int = 20) -> list[dict[str, Any]]:
        return self.vulns.exposure_report()[:limit]

    def _list_detections(self) -> list[dict[str, Any]]:
        return [
            {"id": r.id, "title": r.title, "level": r.level,
             "logsource": r.logsource, "tags": list(r.tags),
             "falsepositives": list(r.falsepositives)}
            for r in self.rules
        ]

    # -- ACT handlers -----------------------------------------------------

    def _make_act_handler(self, name: str):
        def handler(*, proposal: ActionProposal, approver: str, **_: Any) -> dict[str, Any]:
            record = {"action": name, "target": proposal.target,
                      "proposal_id": proposal.id, "approver": approver}
            self.executed.append(record)
            return {**record, "status": "executed"}
        return handler

    # -- the single entry point ------------------------------------------

    def call(self, tool: str, *, actor: str = "agent", approval_token: str | None = None,
             **kwargs: Any) -> Any:
        """Invoke a tool and record the attempt, successful or not.

        Refusals are logged with the same weight as successes. An agent that tried
        to isolate a host and was stopped is the single most interesting line in
        the log, and a system that only records what succeeded would omit it.
        """
        spec_capability = self.gate.spec(tool).capability.value
        try:
            result = self.gate.invoke(tool, actor=actor, approval_token=approval_token, **kwargs)
        except GateViolation as exc:
            self.audit.record(actor=actor, tool=tool, capability=spec_capability,
                              arguments=kwargs, outcome=f"REFUSED: {exc}")
            raise
        self.audit.record(actor=actor, tool=tool, capability=spec_capability,
                          arguments=kwargs, outcome="ok")
        return result

    # -- human-side operations (never reachable by the agent) -------------

    def approve(self, proposal_id: str, approver: str) -> str:
        token = self.gate.approve(proposal_id, approver)
        self.audit.record(actor=approver, tool="approve", capability="human",
                          arguments={"proposal_id": proposal_id}, outcome="approved")
        return token

    def reject(self, proposal_id: str, approver: str) -> None:
        self.gate.reject(proposal_id, approver)
        self.audit.record(actor=approver, tool="reject", capability="human",
                          arguments={"proposal_id": proposal_id}, outcome="rejected")


def build_mcp_server(service: AlertsmithService | None = None):
    """Wrap the service as an MCP server. Requires the `mcp` package."""
    from mcp.server.fastmcp import FastMCP  # imported lazily; optional dependency

    svc = service or AlertsmithService()
    app = FastMCP("alertsmith")

    @app.tool()
    def list_alerts(limit: int = 50) -> list[dict[str, Any]]:
        """List open alerts."""
        return svc.call("list_alerts", limit=limit)

    @app.tool()
    def get_alert(alert_id: str) -> dict[str, Any]:
        """Fetch one alert, including untrusted attacker-controlled fields."""
        return svc.call("get_alert", alert_id=alert_id)

    @app.tool()
    def triage_alert(alert_id: str) -> dict[str, Any]:
        """Score one alert and explain which signals drove the score."""
        return svc.call("triage_alert", alert_id=alert_id)

    @app.tool()
    def rank_alerts(limit: int = 20) -> list[dict[str, Any]]:
        """Rank the queue by triage score."""
        return svc.call("rank_alerts", limit=limit)

    @app.tool()
    def propose_action(action: str, target: str, rationale: str,
                       alert_ids: list[str] | None = None) -> dict[str, Any]:
        """Recommend a containment action. This does NOT execute it."""
        return svc.call("propose_action", action=action, target=target,
                        rationale=rationale, alert_ids=alert_ids)

    @app.tool()
    def list_proposals() -> list[dict[str, Any]]:
        """List proposals awaiting human approval."""
        return svc.call("list_proposals")

    @app.tool()
    def vulnerability_context(alert_id: str) -> dict[str, Any]:
        """Vulnerability posture of the asset this alert fired on."""
        return svc.call("vulnerability_context", alert_id=alert_id)

    @app.tool()
    def exposure_report(limit: int = 20) -> list[dict[str, Any]]:
        """Assets ranked by exploitable exposure rather than by CVSS."""
        return svc.call("exposure_report", limit=limit)

    @app.tool()
    def list_detections() -> list[dict[str, Any]]:
        """The Sigma ruleset in force, with documented false positives."""
        return svc.call("list_detections")

    return app, svc


def main() -> None:
    app, _ = build_mcp_server()
    app.run()


if __name__ == "__main__":
    main()
