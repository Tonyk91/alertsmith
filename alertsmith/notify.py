"""Slack and Jira: where the human in human-in-the-loop actually is.

A gate that requires human approval needs somewhere the human already is at
03:00, and that is Slack, not a console nobody has open. This module posts the
proposal there and opens the Jira ticket that gives the decision a paper trail.

The security property that matters here, and the reason this is not a thin API
wrapper:

    **the approval token never leaves the server.**

Slack carries only a proposal id. When someone presses Approve, the interaction
is verified by HMAC against the signing secret, the timestamp is checked against
a replay window, the presser is checked against an authorised-approver list, and
*only then* is a token minted server-side and consumed immediately. Nothing an
attacker can observe in Slack — or forge into it — yields anything replayable,
because the thing that authorises execution never travels.

Transports are injected. The tests run the whole flow, signature verification
included, without a network.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

from .models import ActionProposal, TriageResult

SLACK_REPLAY_WINDOW_SECONDS = 300
SLACK_SIGNATURE_VERSION = "v0"


class Transport(Protocol):
    """Minimal HTTP surface, so tests substitute a recorder."""

    def post(self, url: str, payload: dict[str, Any],
             headers: dict[str, str]) -> dict[str, Any]: ...


class UrllibTransport:
    def __init__(self, timeout: float = 10.0):
        self.timeout = timeout

    def post(self, url: str, payload: dict[str, Any],
             headers: dict[str, str]) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(url, data=body, method="POST",
                                         headers={"Content-Type": "application/json", **headers})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raise NotifyError(f"{url} returned {exc.code}: {exc.read()[:200]!r}") from exc
        except urllib.error.URLError as exc:
            raise NotifyError(f"{url} unreachable: {exc.reason}") from exc


class RecordingTransport:
    """Captures calls instead of making them."""

    def __init__(self, responses: dict[str, dict[str, Any]] | None = None):
        self.calls: list[tuple[str, dict[str, Any], dict[str, str]]] = []
        self.responses = responses or {}

    def post(self, url: str, payload: dict[str, Any],
             headers: dict[str, str]) -> dict[str, Any]:
        self.calls.append((url, payload, headers))
        for pattern, response in self.responses.items():
            if pattern in url:
                return response
        return {"ok": True}


class NotifyError(RuntimeError):
    pass


class SignatureError(NotifyError):
    """Raised when a Slack interaction fails verification. Never swallow this."""


# --------------------------------------------------------------------------
# Slack
# --------------------------------------------------------------------------

def verify_slack_signature(*, signing_secret: str, timestamp: str, body: str,
                           signature: str, now: float | None = None) -> None:
    """Verify an inbound Slack interaction, or raise.

    Two checks, both required. The HMAC proves the request came from Slack; the
    timestamp window stops a captured-and-replayed approval from working an hour
    later. Comparison is constant-time — a fast string compare here leaks the
    signature one byte at a time.
    """
    try:
        age = abs((now if now is not None else time.time()) - float(timestamp))
    except (TypeError, ValueError) as exc:
        raise SignatureError(f"unparsable timestamp: {timestamp!r}") from exc

    if age > SLACK_REPLAY_WINDOW_SECONDS:
        raise SignatureError(f"timestamp outside replay window ({age:.0f}s)")

    base = f"{SLACK_SIGNATURE_VERSION}:{timestamp}:{body}".encode("utf-8")
    expected = f"{SLACK_SIGNATURE_VERSION}=" + hmac.new(
        signing_secret.encode("utf-8"), base, hashlib.sha256).hexdigest()

    if not hmac.compare_digest(expected, signature):
        raise SignatureError("signature mismatch")


def _blocks_for(proposal: ActionProposal, triage: TriageResult | None,
                vuln_context: dict[str, Any] | None) -> list[dict[str, Any]]:
    lines = [
        f"*Action proposed:* `{proposal.action}` on `{proposal.target}`",
        f"*Why:* {proposal.rationale}",
    ]
    if proposal.alert_ids:
        lines.append(f"*Alerts:* {', '.join(proposal.alert_ids)}")
    if triage is not None:
        lines.append(f"*Triage score:* {triage.score} ({triage.verdict.value})")
    if vuln_context and vuln_context.get("worst"):
        worst = vuln_context["worst"]
        exploited = " — known exploited" if worst.get("known_exploited") else ""
        lines.append(f"*Asset exposure:* {worst['cve']} CVSS {worst['cvss']}{exploited}")

    return [
        {"type": "header",
         "text": {"type": "plain_text", "text": "Approval required"}},
        {"type": "section",
         "text": {"type": "mrkdwn", "text": "\n".join(lines)}},
        {"type": "context",
         "elements": [{"type": "mrkdwn",
                       "text": "Alertsmith proposed this. Nothing has happened yet."}]},
        {"type": "actions", "block_id": proposal.id, "elements": [
            {"type": "button", "style": "primary", "action_id": "approve",
             "text": {"type": "plain_text", "text": "Approve"},
             # Only the id travels. The token is minted server-side after the
             # signature and the approver identity are both verified.
             "value": proposal.id,
             "confirm": {
                 "title": {"type": "plain_text", "text": "Execute this action?"},
                 "text": {"type": "mrkdwn",
                          "text": f"`{proposal.action}` on `{proposal.target}`"},
                 "confirm": {"type": "plain_text", "text": "Execute"},
                 "deny": {"type": "plain_text", "text": "Cancel"}}},
            {"type": "button", "style": "danger", "action_id": "reject",
             "text": {"type": "plain_text", "text": "Reject"},
             "value": proposal.id},
        ]},
    ]


@dataclass
class SlackNotifier:
    webhook_url: str
    signing_secret: str = ""
    authorised_approvers: frozenset[str] = frozenset()
    transport: Transport = field(default_factory=UrllibTransport)

    def request_approval(self, proposal: ActionProposal, *,
                         triage: TriageResult | None = None,
                         vuln_context: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = {
            "text": f"Approval required: {proposal.action} on {proposal.target}",
            "blocks": _blocks_for(proposal, triage, vuln_context),
        }
        return self.transport.post(self.webhook_url, payload, {})

    def handle_interaction(self, *, body: str, timestamp: str, signature: str,
                           now: float | None = None) -> dict[str, Any]:
        """Verify and decode a button press. Raises on anything suspicious.

        Returns the decision for the caller to act on. This function deliberately
        does not act on it — minting and consuming the token stays with whoever
        owns the Gate, so that the only place execution can begin is one place.
        """
        if not self.signing_secret:
            raise SignatureError("no signing secret configured; refusing interaction")

        verify_slack_signature(signing_secret=self.signing_secret, timestamp=timestamp,
                               body=body, signature=signature, now=now)

        try:
            payload = json.loads(body)
        except json.JSONDecodeError as exc:
            raise NotifyError("interaction body is not JSON") from exc

        actions = payload.get("actions") or []
        if not actions:
            raise NotifyError("interaction carries no action")
        action = actions[0]

        user = payload.get("user", {})
        approver = user.get("username") or user.get("id") or ""

        if self.authorised_approvers and approver not in self.authorised_approvers:
            # A valid signature proves Slack sent it. It does not prove this
            # person may contain a production host.
            raise SignatureError(f"{approver!r} is not an authorised approver")

        decision = action.get("action_id")
        if decision not in ("approve", "reject"):
            raise NotifyError(f"unknown action_id: {decision!r}")

        return {"decision": decision, "proposal_id": action.get("value", ""),
                "approver": approver}


# --------------------------------------------------------------------------
# Jira
# --------------------------------------------------------------------------

@dataclass
class JiraNotifier:
    base_url: str
    project_key: str
    auth_header: str = ""
    transport: Transport = field(default_factory=UrllibTransport)

    def create_incident(self, proposal: ActionProposal, *,
                        triage: TriageResult | None = None,
                        vuln_context: dict[str, Any] | None = None) -> str:
        """Open a ticket for the decision. Returns the issue key."""
        description = [
            f"Proposed action: {proposal.action} on {proposal.target}",
            f"Rationale: {proposal.rationale}",
            f"Proposal id: {proposal.id}",
        ]
        if proposal.alert_ids:
            description.append(f"Alerts: {', '.join(proposal.alert_ids)}")
        if triage is not None:
            description.append(f"Triage: {triage.summary}")
        if vuln_context:
            description.append(f"Asset exposure: {json.dumps(vuln_context, indent=2)}")
        description.append(
            "Approval is recorded in the Alertsmith audit log; this ticket is the "
            "narrative, not the control.")

        payload = {"fields": {
            "project": {"key": self.project_key},
            "summary": f"[Alertsmith] {proposal.action} proposed for {proposal.target}",
            "description": "\n".join(description),
            "issuetype": {"name": "Incident"},
            "labels": ["alertsmith", "awaiting-approval", proposal.action],
        }}

        headers = {"Authorization": self.auth_header} if self.auth_header else {}
        response = self.transport.post(f"{self.base_url}/rest/api/3/issue", payload, headers)
        key = response.get("key", "")
        if not key:
            raise NotifyError(f"Jira did not return an issue key: {response}")
        return key


# --------------------------------------------------------------------------
# escalation
# --------------------------------------------------------------------------

@dataclass
class Escalation:
    """Wires the two together into one playbook step."""

    slack: SlackNotifier | None = None
    jira: JiraNotifier | None = None
    on_error: Callable[[str, Exception], None] | None = None

    def escalate(self, proposal: ActionProposal, *,
                 triage: TriageResult | None = None,
                 vuln_context: dict[str, Any] | None = None) -> dict[str, Any]:
        """Notify everywhere, and report what failed rather than aborting.

        If Jira is down, the Slack approval still needs to go out — an incident
        response path that stops because a ticketing system is unavailable has
        made the outage worse.
        """
        result: dict[str, Any] = {"proposal_id": proposal.id, "jira": None,
                                  "slack": False, "errors": []}

        if self.jira is not None:
            try:
                result["jira"] = self.jira.create_incident(
                    proposal, triage=triage, vuln_context=vuln_context)
            except (NotifyError, KeyError, ValueError) as exc:
                result["errors"].append(f"jira: {exc}")
                if self.on_error:
                    self.on_error("jira", exc)

        if self.slack is not None:
            try:
                self.slack.request_approval(proposal, triage=triage, vuln_context=vuln_context)
                result["slack"] = True
            except (NotifyError, KeyError, ValueError) as exc:
                result["errors"].append(f"slack: {exc}")
                if self.on_error:
                    self.on_error("slack", exc)

        return result
