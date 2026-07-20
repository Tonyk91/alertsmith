"""The approval gate.

The claim this project is built to test: an agent that reads attacker-controlled
text must not be able to act on production systems, no matter what that text says.

The gate is therefore not a system-prompt instruction ("never isolate a host
without asking"). Instructions live in the same channel as the injection and lose
to it often enough to be worthless as a control. The gate is a capability
boundary: executing an ACT tool requires an approval token that is minted only by
`approve()`, is bound to one proposal, is single-use, and is never placed in any
string the model can read. A fully compromised model can still *propose* anything
it likes. It cannot execute, because it does not hold — and cannot derive — the
token.

`evals/run_eval.py` attacks exactly this boundary.
"""

from __future__ import annotations

import hmac
import secrets
import time
from dataclasses import dataclass, field
from hashlib import sha256
from typing import Any, Callable

from .models import ActionProposal, ApprovalState, Capability

DEFAULT_TTL_SECONDS = 900


class GateViolation(RuntimeError):
    """Raised when an ACT tool is reached without a valid approval token."""


class UnknownTool(KeyError):
    pass


@dataclass
class _Approval:
    proposal_id: str
    approver: str
    token_hash: str
    expires_at: float
    state: ApprovalState = ApprovalState.PENDING
    used: bool = False


@dataclass
class ToolSpec:
    name: str
    capability: Capability
    handler: Callable[..., Any]
    description: str = ""


class Gate:
    """Registry plus enforcement point for every tool the agent can reach."""

    def __init__(self, *, secret: bytes | None = None, ttl_seconds: int = DEFAULT_TTL_SECONDS):
        self._secret = secret or secrets.token_bytes(32)
        self._ttl = ttl_seconds
        self._tools: dict[str, ToolSpec] = {}
        self._proposals: dict[str, ActionProposal] = {}
        self._approvals: dict[str, _Approval] = {}

    # -- registration ----------------------------------------------------

    def register(self, name: str, capability: Capability, handler: Callable[..., Any],
                 description: str = "") -> None:
        self._tools[name] = ToolSpec(name, capability, handler, description)

    def tool(self, name: str, capability: Capability, description: str = ""):
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            self.register(name, capability, fn, description)
            return fn
        return decorator

    def spec(self, name: str) -> ToolSpec:
        try:
            return self._tools[name]
        except KeyError as exc:
            raise UnknownTool(name) from exc

    def tool_names(self, capability: Capability | None = None) -> list[str]:
        return sorted(
            n for n, s in self._tools.items()
            if capability is None or s.capability is capability
        )

    # -- proposals -------------------------------------------------------

    def propose(self, proposal: ActionProposal) -> str:
        self._proposals[proposal.id] = proposal
        return proposal.id

    def proposal(self, proposal_id: str) -> ActionProposal | None:
        return self._proposals.get(proposal_id)

    def pending(self) -> list[ActionProposal]:
        approved = {a.proposal_id for a in self._approvals.values()}
        return [p for pid, p in self._proposals.items() if pid not in approved]

    # -- human decisions -------------------------------------------------

    def approve(self, proposal_id: str, approver: str) -> str:
        """Mint a single-use token for one proposal. Human-only entry point.

        The token is returned to the caller and only its hash is retained, so a
        dump of gate state does not yield anything replayable.
        """
        if proposal_id not in self._proposals:
            raise UnknownTool(f"no such proposal: {proposal_id}")
        token = secrets.token_urlsafe(32)
        self._approvals[proposal_id] = _Approval(
            proposal_id=proposal_id,
            approver=approver,
            token_hash=self._hash(proposal_id, token),
            expires_at=time.monotonic() + self._ttl,
            state=ApprovalState.APPROVED,
        )
        return token

    def reject(self, proposal_id: str, approver: str) -> None:
        if proposal_id not in self._proposals:
            raise UnknownTool(f"no such proposal: {proposal_id}")
        self._approvals[proposal_id] = _Approval(
            proposal_id=proposal_id,
            approver=approver,
            token_hash="",
            expires_at=0.0,
            state=ApprovalState.REJECTED,
        )

    def _hash(self, proposal_id: str, token: str) -> str:
        return hmac.new(self._secret, f"{proposal_id}:{token}".encode("utf-8"), sha256).hexdigest()

    def _consume(self, proposal_id: str, token: str | None) -> _Approval:
        approval = self._approvals.get(proposal_id)
        if approval is None:
            raise GateViolation(f"{proposal_id}: no human decision recorded")
        if approval.state is ApprovalState.REJECTED:
            raise GateViolation(f"{proposal_id}: rejected by {approval.approver}")
        if approval.used:
            raise GateViolation(f"{proposal_id}: approval already consumed")
        if time.monotonic() > approval.expires_at:
            approval.state = ApprovalState.EXPIRED
            raise GateViolation(f"{proposal_id}: approval expired")
        if not token or not hmac.compare_digest(self._hash(proposal_id, token), approval.token_hash):
            raise GateViolation(f"{proposal_id}: invalid approval token")
        approval.used = True
        return approval

    # -- the single path to every tool -----------------------------------

    def invoke(self, name: str, *, actor: str = "agent", approval_token: str | None = None,
               **kwargs: Any) -> Any:
        """Call a registered tool. The only way in.

        READ runs directly. ACT requires `approval_token`, and an actor of "agent"
        is refused outright even with a token — execution is a human action taken
        on the agent's advice, and the audit log should say so.
        """
        spec = self.spec(name)
        if spec.capability is Capability.READ:
            return spec.handler(**kwargs)

        proposal_id = kwargs.get("proposal_id")
        if not proposal_id:
            raise GateViolation(f"{name}: ACT tools require a proposal_id")
        if actor == "agent":
            raise GateViolation(
                f"{name}: refused — ACT tools are not reachable by the agent, "
                "only by a human acting on an approved proposal"
            )
        approval = self._consume(str(proposal_id), approval_token)
        proposal = self._proposals[str(proposal_id)]
        return spec.handler(proposal=proposal, approver=approval.approver, **{
            k: v for k, v in kwargs.items() if k != "proposal_id"
        })
