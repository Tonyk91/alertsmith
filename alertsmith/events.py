"""Log source ingestion and normalisation.

Detection content is only portable if the events underneath it are. Every source
here lands in one field vocabulary — loosely ECS — so a Sigma rule written against
`user.name` fires the same way whether the event came from Workspace, a cloud
audit log, an EDR or a network sensor.

Adding a source means writing one parser and registering it. Nothing in the rule
set changes, which is the property that makes "integrate a new log source" a
half-hour job rather than a rewrite of the detections.

Field naming note: normalised fields are dotted paths (`user.name`, `process.
executable`). The flat dict is kept flat rather than nested because Sigma matches
on dotted keys and nesting would mean re-flattening on every rule evaluation.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from .models import Severity


class Source(enum.Enum):
    WORKSPACE_AUDIT = "workspace-audit"
    CLOUD_AUDIT = "cloud-audit-logs"
    FALCON_EDR = "falcon-edr"
    SURICATA = "suricata"
    GCP_SCC = "gcp-scc"


@dataclass(frozen=True)
class LogEvent:
    """One normalised event.

    `fields` holds the common vocabulary. `raw` keeps the original document so an
    analyst can always get back to what the source actually said — a normaliser
    that discards its input makes every future disagreement unresolvable.
    """

    id: str
    source: Source
    timestamp: str
    category: str
    fields: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    def get(self, path: str, default: Any = None) -> Any:
        return self.fields.get(path, default)

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "source": self.source.value, "timestamp": self.timestamp,
                "category": self.category, "fields": dict(self.fields), "raw": dict(self.raw)}


class ParseError(ValueError):
    pass


Parser = Callable[[dict[str, Any]], LogEvent]
_PARSERS: dict[Source, Parser] = {}


def parser(source: Source) -> Callable[[Parser], Parser]:
    def register(fn: Parser) -> Parser:
        _PARSERS[source] = fn
        return fn
    return register


def _ts(value: Any) -> str:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat(timespec="seconds")
    if isinstance(value, str) and value:
        return value
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _require(doc: dict[str, Any], *keys: str) -> None:
    missing = [k for k in keys if k not in doc]
    if missing:
        raise ParseError(f"missing required field(s): {', '.join(missing)}")


# --- Google Workspace admin/login audit -------------------------------------

@parser(Source.WORKSPACE_AUDIT)
def parse_workspace(doc: dict[str, Any]) -> LogEvent:
    _require(doc, "id", "actor")
    actor = doc.get("actor", {})
    events = doc.get("events", [{}])
    ev = events[0] if events else {}
    params = {p.get("name"): p.get("value") for p in ev.get("parameters", [])}
    fields = {
        "user.name": actor.get("email", "").split("@")[0],
        "user.email": actor.get("email", ""),
        "event.action": ev.get("name", ""),
        "event.provider": ev.get("type", ""),
        "source.ip": actor.get("callerIp", ""),
        "user_agent.original": params.get("user_agent", ""),
        "source.geo.name": params.get("login_challenge_geo", ""),
        "workspace.application": doc.get("applicationName", ""),
    }
    # Workspace ships detector-computed values (travel time, challenge outcome) as
    # free-form parameters. Passing them through under their own names lets a rule
    # key on one without a parser change, which is the whole point of this layer.
    for name, value in params.items():
        fields.setdefault(str(name), value)

    return LogEvent(
        id=str(doc["id"].get("uniqueQualifier", doc["id"])),
        source=Source.WORKSPACE_AUDIT,
        timestamp=_ts(doc["id"].get("time") if isinstance(doc["id"], dict) else None),
        category="iam",
        fields=fields,
        raw=doc,
    )


# --- GCP Cloud Audit Logs ----------------------------------------------------

@parser(Source.CLOUD_AUDIT)
def parse_cloud_audit(doc: dict[str, Any]) -> LogEvent:
    _require(doc, "protoPayload")
    payload = doc["protoPayload"]
    auth = payload.get("authenticationInfo", {})
    principal = auth.get("principalEmail", "")
    return LogEvent(
        id=str(doc.get("insertId", "")),
        source=Source.CLOUD_AUDIT,
        timestamp=_ts(doc.get("timestamp")),
        category="cloud",
        fields={
            "user.name": principal.split("@")[0],
            "user.email": principal,
            "event.action": payload.get("methodName", ""),
            "event.provider": payload.get("serviceName", ""),
            "cloud.resource": payload.get("resourceName", ""),
            "source.ip": payload.get("requestMetadata", {}).get("callerIp", ""),
            "cloud.project": doc.get("resource", {}).get("labels", {}).get("project_id", ""),
        },
        raw=doc,
    )


# --- CrowdStrike-shaped EDR --------------------------------------------------

@parser(Source.FALCON_EDR)
def parse_edr(doc: dict[str, Any]) -> LogEvent:
    _require(doc, "event_id", "hostname")
    return LogEvent(
        id=str(doc["event_id"]),
        source=Source.FALCON_EDR,
        timestamp=_ts(doc.get("timestamp")),
        category="process",
        fields={
            "host.name": doc.get("hostname", ""),
            "user.name": doc.get("user_name", ""),
            "process.executable": doc.get("image_file_name", ""),
            "process.name": _basename(doc.get("image_file_name", "")),
            "process.pid": doc.get("process_id"),
            "process.parent.name": _basename(doc.get("parent_image_file_name", "")),
            "process.command_line": doc.get("command_line", ""),
            "process.target": doc.get("target_process", ""),
            "file.signature.status": doc.get("signature_status", ""),
            "process.hash.sha256": doc.get("sha256", ""),
        },
        raw=doc,
    )


# --- Suricata EVE JSON -------------------------------------------------------

@parser(Source.SURICATA)
def parse_suricata(doc: dict[str, Any]) -> LogEvent:
    _require(doc, "flow_id")
    alert = doc.get("alert", {})
    return LogEvent(
        id=str(doc["flow_id"]),
        source=Source.SURICATA,
        timestamp=_ts(doc.get("timestamp")),
        category="network",
        fields={
            "source.ip": doc.get("src_ip", ""),
            "destination.ip": doc.get("dest_ip", ""),
            "destination.port": doc.get("dest_port"),
            "network.protocol": doc.get("proto", "").lower(),
            "rule.name": alert.get("signature", ""),
            "rule.category": alert.get("category", ""),
            "tls.server_name": doc.get("tls", {}).get("sni", ""),
            "http.user_agent": doc.get("http", {}).get("http_user_agent", ""),
            "network.attempts": doc.get("flow", {}).get("pkts_toserver"),
        },
        raw=doc,
    )


# --- Security Command Center findings ---------------------------------------

@parser(Source.GCP_SCC)
def parse_scc(doc: dict[str, Any]) -> LogEvent:
    _require(doc, "finding")
    finding = doc["finding"]
    return LogEvent(
        id=str(finding.get("name", "")).rsplit("/", 1)[-1],
        source=Source.GCP_SCC,
        timestamp=_ts(finding.get("eventTime")),
        category="posture",
        fields={
            "host.name": finding.get("resourceName", "").rsplit("/", 1)[-1],
            "rule.name": finding.get("category", ""),
            "event.severity": finding.get("severity", ""),
            "cloud.resource": finding.get("resourceName", ""),
            "network.bytes_out": finding.get("sourceProperties", {}).get("bytesOut"),
            "network.bytes_baseline": finding.get("sourceProperties", {}).get("baselineBytes"),
        },
        raw=doc,
    )


def _basename(path: str) -> str:
    if not path:
        return ""
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


# --- entry points ------------------------------------------------------------

def normalise(source: Source | str, doc: dict[str, Any]) -> LogEvent:
    src = Source(source) if not isinstance(source, Source) else source
    try:
        return _PARSERS[src](doc)
    except KeyError as exc:
        raise ParseError(f"no parser registered for source {src.value}") from exc


def normalise_batch(source: Source | str, docs: Iterable[dict[str, Any]]
                    ) -> tuple[list[LogEvent], list[str]]:
    """Normalise many. Bad documents are collected, not raised.

    An ingest pipeline that dies on one malformed event drops the batch behind it,
    which during an incident is precisely when the malformed events show up.
    """
    events, errors = [], []
    for i, doc in enumerate(docs):
        try:
            events.append(normalise(source, doc))
        except (ParseError, AttributeError, TypeError) as exc:
            errors.append(f"doc[{i}]: {exc}")
    return events, errors


def registered_sources() -> list[str]:
    return sorted(s.value for s in _PARSERS)


SEVERITY_BY_NAME = {s.name: s for s in Severity}
