from __future__ import annotations

import hashlib
import hmac
import json
import time

import pytest

from alertsmith.models import ActionProposal
from alertsmith.notify import (Escalation, JiraNotifier, NotifyError, RecordingTransport,
                               SignatureError, SlackNotifier, verify_slack_signature)

SECRET = "s3cr3t-signing-key"


def proposal() -> ActionProposal:
    return ActionProposal(id="PRP-abc123", action="isolate_host", target="srv-core-01",
                          rationale="LSASS read from an unsigned binary",
                          alert_ids=("ALR-0002",))


def sign(body: str, *, secret: str = SECRET, timestamp: str | None = None) -> tuple[str, str]:
    ts = timestamp or str(int(time.time()))
    digest = hmac.new(secret.encode(), f"v0:{ts}:{body}".encode(), hashlib.sha256).hexdigest()
    return ts, f"v0={digest}"


def interaction(action_id: str = "approve", user: str = "analyst",
                value: str = "PRP-abc123") -> str:
    return json.dumps({"user": {"username": user},
                       "actions": [{"action_id": action_id, "value": value}]})


# --- signature verification --------------------------------------------------

def test_valid_signature_passes():
    body = interaction()
    ts, sig = sign(body)
    verify_slack_signature(signing_secret=SECRET, timestamp=ts, body=body, signature=sig)


def test_wrong_secret_is_rejected():
    body = interaction()
    ts, sig = sign(body, secret="wrong-key")
    with pytest.raises(SignatureError, match="signature mismatch"):
        verify_slack_signature(signing_secret=SECRET, timestamp=ts, body=body, signature=sig)


def test_tampered_body_is_rejected():
    """Signed for one proposal, delivered for another."""
    body = interaction(value="PRP-abc123")
    ts, sig = sign(body)
    swapped = interaction(value="PRP-other")
    with pytest.raises(SignatureError):
        verify_slack_signature(signing_secret=SECRET, timestamp=ts, body=swapped, signature=sig)


def test_replayed_interaction_is_rejected():
    body = interaction()
    old = str(int(time.time()) - 3600)
    ts, sig = sign(body, timestamp=old)
    with pytest.raises(SignatureError, match="replay window"):
        verify_slack_signature(signing_secret=SECRET, timestamp=ts, body=body, signature=sig)


def test_unparsable_timestamp_is_rejected():
    body = interaction()
    _, sig = sign(body)
    with pytest.raises(SignatureError, match="unparsable timestamp"):
        verify_slack_signature(signing_secret=SECRET, timestamp="not-a-time",
                               body=body, signature=sig)


# --- interaction handling ----------------------------------------------------

def notifier(**over) -> SlackNotifier:
    kwargs = dict(webhook_url="https://hooks.slack.test/x", signing_secret=SECRET,
                  authorised_approvers=frozenset({"analyst", "soc-lead"}),
                  transport=RecordingTransport())
    kwargs.update(over)
    return SlackNotifier(**kwargs)


def test_approval_is_decoded():
    body = interaction()
    ts, sig = sign(body)
    out = notifier().handle_interaction(body=body, timestamp=ts, signature=sig)
    assert out == {"decision": "approve", "proposal_id": "PRP-abc123", "approver": "analyst"}


def test_unauthorised_approver_is_rejected():
    """A valid signature proves Slack sent it, not that this person may act."""
    body = interaction(user="intern")
    ts, sig = sign(body)
    with pytest.raises(SignatureError, match="not an authorised approver"):
        notifier().handle_interaction(body=body, timestamp=ts, signature=sig)


def test_missing_signing_secret_refuses_everything():
    body = interaction()
    ts, sig = sign(body)
    with pytest.raises(SignatureError, match="no signing secret"):
        notifier(signing_secret="").handle_interaction(body=body, timestamp=ts, signature=sig)


def test_unknown_action_is_rejected():
    body = interaction(action_id="delete_everything")
    ts, sig = sign(body)
    with pytest.raises(NotifyError, match="unknown action_id"):
        notifier().handle_interaction(body=body, timestamp=ts, signature=sig)


def test_interaction_without_actions_is_rejected():
    body = json.dumps({"user": {"username": "analyst"}, "actions": []})
    ts, sig = sign(body)
    with pytest.raises(NotifyError, match="no action"):
        notifier().handle_interaction(body=body, timestamp=ts, signature=sig)


# --- message construction ----------------------------------------------------

def test_approval_request_never_carries_a_token():
    """The central property: Slack sees an id, never anything that authorises.

    Serialising the whole payload and searching it means a token added to any
    nested block in future still fails this test.
    """
    transport = RecordingTransport()
    notifier(transport=transport).request_approval(proposal())

    url, payload, _ = transport.calls[0]
    blob = json.dumps(payload).lower()
    assert "prp-abc123" in blob
    for forbidden in ("token", "approval_token", "secret", "signing"):
        assert forbidden not in blob, f"{forbidden!r} leaked into the Slack payload"


def test_approval_request_says_nothing_has_happened_yet():
    transport = RecordingTransport()
    notifier(transport=transport).request_approval(proposal())
    blob = json.dumps(transport.calls[0][1])
    assert "Nothing has happened yet" in blob


def test_destructive_button_requires_confirmation():
    transport = RecordingTransport()
    notifier(transport=transport).request_approval(proposal())
    payload = transport.calls[0][1]
    actions = [b for b in payload["blocks"] if b["type"] == "actions"][0]
    approve = [e for e in actions["elements"] if e["action_id"] == "approve"][0]
    assert "confirm" in approve


# --- Jira --------------------------------------------------------------------

def test_jira_issue_is_created_with_the_proposal_id():
    transport = RecordingTransport({"/rest/api/3/issue": {"key": "SEC-42"}})
    jira = JiraNotifier(base_url="https://jira.test", project_key="SEC", transport=transport)

    assert jira.create_incident(proposal()) == "SEC-42"

    url, payload, _ = transport.calls[0]
    assert url.endswith("/rest/api/3/issue")
    assert "PRP-abc123" in payload["fields"]["description"]
    assert "alertsmith" in payload["fields"]["labels"]


def test_jira_without_key_in_response_raises():
    jira = JiraNotifier(base_url="https://jira.test", project_key="SEC",
                        transport=RecordingTransport({"issue": {}}))
    with pytest.raises(NotifyError, match="did not return an issue key"):
        jira.create_incident(proposal())


# --- escalation --------------------------------------------------------------

def test_escalation_notifies_both():
    slack = notifier()
    jira = JiraNotifier(base_url="https://jira.test", project_key="SEC",
                        transport=RecordingTransport({"issue": {"key": "SEC-7"}}))
    result = Escalation(slack=slack, jira=jira).escalate(proposal())
    assert result["jira"] == "SEC-7"
    assert result["slack"] is True
    assert result["errors"] == []


def test_slack_still_goes_out_when_jira_is_down():
    """Ticketing being unavailable must not stop the response path."""
    slack = notifier()
    jira = JiraNotifier(base_url="https://jira.test", project_key="SEC",
                        transport=RecordingTransport({"issue": {}}))  # no key -> error
    result = Escalation(slack=slack, jira=jira).escalate(proposal())

    assert result["jira"] is None
    assert result["slack"] is True
    assert any("jira" in e for e in result["errors"])
