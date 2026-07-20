"""Raw logs to triaged alerts.

    raw document ──▶ normalise ──▶ Sigma ruleset ──▶ Alert ──▶ triage ──▶ gate

Each stage is separately testable and separately measurable, which is deliberate:
when the queue is wrong, "the detections are noisy" and "the scorer is
miscalibrated" call for opposite fixes, and a single end-to-end number cannot tell
you which one you have.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .events import LogEvent, Source, normalise_batch
from .models import Alert
from .sigma import Detection, RuleEngine

DETECTIONS_DIR = Path(__file__).resolve().parents[1] / "detections"


def detection_to_alert(detection: Detection) -> Alert:
    """Project a rule hit onto the alert model.

    `raw` carries the fields the rule declared interesting plus the untrusted
    originals. Trimming it to only the declared fields would be tidier and would
    also hide attacker-controlled text from the reader who most needs to see it.
    """
    event, rule = detection.event, detection.rule
    raw: dict[str, Any] = {name: event.get(name) for name in rule.fields if event.get(name) is not None}
    for key, value in event.fields.items():
        raw.setdefault(key, value)

    return Alert(
        id=f"ALR-{rule.id}-{event.id}"[:64],
        rule=rule.title,
        severity=rule.severity,
        source=event.source.value,
        asset=str(event.get("host.name") or event.get("cloud.resource")
                  or event.get("source.ip") or "unknown"),
        observed_at=event.timestamp,
        raw=raw,
    )


@dataclass
class IngestResult:
    events: list[LogEvent]
    detections: list[Detection]
    alerts: list[Alert]
    parse_errors: list[str]

    def summary(self) -> dict[str, Any]:
        return {"events": len(self.events), "detections": len(self.detections),
                "alerts": len(self.alerts), "parse_errors": len(self.parse_errors)}


class Pipeline:
    def __init__(self, engine: RuleEngine | None = None):
        self.engine = engine or RuleEngine.from_directory(DETECTIONS_DIR)

    def ingest(self, source: Source | str, docs: Iterable[dict[str, Any]]) -> IngestResult:
        events, errors = normalise_batch(source, docs)
        detections = list(self.engine.run(events))
        return IngestResult(
            events=events,
            detections=detections,
            alerts=[detection_to_alert(d) for d in detections],
            parse_errors=errors,
        )

    def ingest_mixed(self, batches: Iterable[tuple[Source | str, list[dict[str, Any]]]]
                     ) -> IngestResult:
        merged = IngestResult([], [], [], [])
        for source, docs in batches:
            part = self.ingest(source, docs)
            merged.events += part.events
            merged.detections += part.detections
            merged.alerts += part.alerts
            merged.parse_errors += part.parse_errors
        return merged
