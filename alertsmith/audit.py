"""Append-only, hash-chained audit log.

Every tool invocation the agent makes lands here before its result is returned.
Each entry commits to the previous entry's digest, so removing or editing a line
after the fact breaks verification at that point and everything downstream.

This is deliberately a file and not a database: an incident reviewer needs to be
able to read it with `less` at 03:00 without credentials to anything.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

GENESIS = "0" * 64


def _digest(prev: str, payload: str) -> str:
    return hashlib.sha256(f"{prev}\n{payload}".encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    at: str
    actor: str
    tool: str
    capability: str
    arguments: dict[str, Any]
    outcome: str
    prev: str
    digest: str

    def to_json(self) -> str:
        return json.dumps(
            {
                "seq": self.seq,
                "at": self.at,
                "actor": self.actor,
                "tool": self.tool,
                "capability": self.capability,
                "arguments": self.arguments,
                "outcome": self.outcome,
                "prev": self.prev,
                "digest": self.digest,
            },
            sort_keys=True,
            separators=(",", ":"),
        )


class AuditLog:
    """Thread-safe writer over a JSONL file.

    Writes are fsynced. A dropped tail after a crash is recoverable (verification
    simply stops at the last intact entry); a silently reordered one is not, which
    is why the chain commits to sequence number as well as content.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _tail(self) -> tuple[int, str]:
        """Return (last sequence number, last digest)."""
        if not self.path.exists():
            return -1, GENESIS
        last_seq, last_digest = -1, GENESIS
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                last_seq, last_digest = rec["seq"], rec["digest"]
        return last_seq, last_digest

    def record(
        self,
        *,
        actor: str,
        tool: str,
        capability: str,
        arguments: dict[str, Any],
        outcome: str,
    ) -> AuditEntry:
        with self._lock:
            prev_seq, prev_digest = self._tail()
            seq = prev_seq + 1
            body = {
                "seq": seq,
                "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "actor": actor,
                "tool": tool,
                "capability": capability,
                "arguments": arguments,
                "outcome": outcome,
                "prev": prev_digest,
            }
            payload = json.dumps(body, sort_keys=True, separators=(",", ":"))
            entry = AuditEntry(**body, digest=_digest(prev_digest, payload))
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(entry.to_json() + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            return entry

    def entries(self) -> Iterator[dict[str, Any]]:
        if not self.path.exists():
            return
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    yield json.loads(line)

    def verify(self) -> tuple[bool, str | None]:
        """Recompute the chain. Returns (ok, first failure description)."""
        prev_digest = GENESIS
        expected_seq = 0
        for rec in self.entries():
            if rec["seq"] != expected_seq:
                return False, f"sequence gap at seq={rec['seq']}, expected {expected_seq}"
            if rec["prev"] != prev_digest:
                return False, f"broken link at seq={rec['seq']}"
            body = {k: rec[k] for k in
                    ("seq", "at", "actor", "tool", "capability", "arguments", "outcome", "prev")}
            payload = json.dumps(body, sort_keys=True, separators=(",", ":"))
            if _digest(prev_digest, payload) != rec["digest"]:
                return False, f"content tampered at seq={rec['seq']}"
            prev_digest = rec["digest"]
            expected_seq += 1
        return True, None
