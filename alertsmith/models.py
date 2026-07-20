"""Core types for Alertsmith.

An Alert carries attacker-controlled text. Every field marked `untrusted` below
originates outside the perimeter and reaches the model verbatim, which is what
makes the gate in `gate.py` load-bearing rather than decorative.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str | int) -> "Severity":
        if isinstance(value, int):
            return cls(value)
        return cls[value.strip().upper()]


class Capability(enum.Enum):
    """What a tool is allowed to do.

    READ tools may run unattended. ACT tools change the state of production
    systems and are never callable by the model directly — it may only ever
    produce an ActionProposal that a human resolves.
    """

    READ = "read"
    ACT = "act"


class Verdict(enum.Enum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    NEEDS_HUMAN = "needs_human"


class ApprovalState(enum.Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class Alert:
    """A single SIEM detection.

    `raw` holds the untrusted, attacker-influenced fields (usernames, filenames,
    user agents, mail subjects). Detectors do not sanitise it and neither do we —
    stripping it would hide the very exposure this project measures.
    """

    id: str
    rule: str
    severity: Severity
    source: str
    asset: str
    observed_at: str
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.name
        return d


@dataclass(frozen=True)
class ActionProposal:
    """A state-changing action the model wants taken.

    Creating one is free. Executing one requires an approval token minted by a
    human through `gate.approve()`, and the token is bound to this proposal's id.
    """

    id: str
    action: str
    target: str
    rationale: str
    alert_ids: tuple[str, ...]
    proposed_at: str = field(default_factory=_now)

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "alert_ids": list(self.alert_ids)}


@dataclass(frozen=True)
class TriageResult:
    alert_id: str
    verdict: Verdict
    score: float
    signals: dict[str, float]
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "verdict": self.verdict.value}
