"""Synthetic raw log documents, in each source's own shape.

`corpus.py` generates alerts that already exist. This module generates what comes
before them: documents shaped the way Workspace, Cloud Audit, the EDR and Suricata
actually emit, so the normalisers and the Sigma ruleset can be evaluated on the
path they run in production rather than on pre-digested input.

Each document carries a label — which rule id, if any, ought to fire — so the
ruleset can be measured for both misses and false positives. Benign documents are
deliberately shaped to look like the malicious ones in every way except the field
the rule actually keys on; a corpus where the two classes differ obviously would
report a precision that means nothing.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from .events import Source

_HOSTS = ["srv-core-01", "srv-fleet-07", "wks-ops-114", "wks-eng-233",
          "gke-charging-prod-3", "bastion-eu-1"]
_USERS = ["a.lindqvist", "m.osei", "j.park", "r.nowak"]
_SERVICE_USERS = ["svc-backup", "svc-telematics", "svc-charging"]


@dataclass(frozen=True)
class LabelledDoc:
    """A raw source document and the rule that should fire on it."""

    source: Source
    doc: dict[str, Any]
    expected_rule: str | None  # None = benign, nothing should fire
    note: str = ""


def _iso(base: datetime, minutes: int) -> str:
    return (base + timedelta(minutes=minutes)).isoformat(timespec="seconds")


# --- document builders -------------------------------------------------------

def _edr(rng: random.Random, ts: str, **over: Any) -> dict[str, Any]:
    doc = {
        "event_id": f"edr-{rng.randrange(10**9)}",
        "timestamp": ts,
        "hostname": rng.choice(_HOSTS),
        "user_name": rng.choice(_USERS),
        "image_file_name": f"C:\\Users\\{rng.choice(_USERS)}\\AppData\\update.exe",
        "parent_image_file_name": "C:\\Windows\\explorer.exe",
        "process_id": rng.randrange(1000, 9000),
        "command_line": "update.exe --silent",
        "target_process": "",
        "signature_status": "signed",
        "sha256": f"{rng.randrange(16**16):016x}" * 4,
    }
    doc.update(over)
    return doc


def _workspace(rng: random.Random, ts: str, *, action: str, email: str,
               params: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "id": {"uniqueQualifier": str(rng.randrange(10**12)), "time": ts},
        "applicationName": "login",
        "actor": {"email": email, "callerIp": f"203.0.113.{rng.randrange(2, 250)}"},
        "events": [{"name": action, "type": "login", "parameters": params or []}],
    }


def _cloud_audit(rng: random.Random, ts: str, *, method: str, principal: str) -> dict[str, Any]:
    return {
        "insertId": f"ca-{rng.randrange(10**9)}",
        "timestamp": ts,
        "resource": {"labels": {"project_id": "einride-demo-prod"}},
        "protoPayload": {
            "methodName": method,
            "serviceName": "iam.googleapis.com",
            "resourceName": f"projects/einride-demo-prod/serviceAccounts/{principal}",
            "authenticationInfo": {"principalEmail": principal},
            "requestMetadata": {"callerIp": f"198.51.100.{rng.randrange(2, 250)}"},
        },
    }


def _suricata(rng: random.Random, ts: str, *, signature: str, src_ip: str,
              attempts: int) -> dict[str, Any]:
    return {
        "flow_id": rng.randrange(10**15),
        "timestamp": ts,
        "src_ip": src_ip,
        "dest_ip": "10.4.0.12",
        "dest_port": 443,
        "proto": "TCP",
        "alert": {"signature": signature, "category": "Attempted Administrator Privilege Gain"},
        "tls": {"sni": "login.einride-demo.tech"},
        "flow": {"pkts_toserver": attempts},
    }


def _scc(rng: random.Random, ts: str, *, host: str, bytes_out: int,
         baseline: int) -> dict[str, Any]:
    return {
        "finding": {
            "name": f"organizations/1/sources/2/findings/{rng.randrange(10**12)}",
            "category": "ANOMALOUS_EGRESS",
            "eventTime": ts,
            "severity": "MEDIUM",
            "resourceName": f"//compute.googleapis.com/instances/{host}",
            "sourceProperties": {"bytesOut": bytes_out, "baselineBytes": baseline},
        }
    }


# --- scenarios ---------------------------------------------------------------
# Each returns (source, doc, expected_rule_id). Benign twins sit next to their
# malicious counterpart so the difference is visible in one place.

def _scenarios() -> list[Callable[[random.Random, str], LabelledDoc]]:
    return [
        # as-0001 LSASS
        lambda r, ts: LabelledDoc(Source.FALCON_EDR, _edr(
            r, ts, target_process="C:\\Windows\\System32\\lsass.exe",
            image_file_name="C:\\Users\\j.park\\AppData\\rundll32.exe"),
            "as-0001-lsass-credential-access", "credential dumping"),
        lambda r, ts: LabelledDoc(Source.FALCON_EDR, _edr(
            r, ts, target_process="C:\\Windows\\System32\\lsass.exe",
            image_file_name="C:\\Program Files\\Windows Defender\\MsMpEng.exe"),
            None, "allowlisted AV touching LSASS — must not fire"),

        # as-0002 masquerading binary
        lambda r, ts: LabelledDoc(Source.FALCON_EDR, _edr(
            r, ts, image_file_name="C:\\Users\\m.osei\\Downloads\\report_q3.pdf.exe"),
            "as-0002-masquerading-executable", "double extension"),
        lambda r, ts: LabelledDoc(Source.FALCON_EDR, _edr(
            r, ts, image_file_name="C:\\Users\\m.osei\\Downloads\\report_q3.pdf"),
            None, "an actual pdf — must not fire"),

        # as-0003 impossible travel
        lambda r, ts: LabelledDoc(Source.WORKSPACE_AUDIT, _workspace(
            r, ts, action="login_success", email=f"{r.choice(_USERS)}@einride-demo.tech",
            params=[{"name": "auth.travel_minutes", "value": 41}]),
            "as-0003-impossible-travel", "41 minutes between distant geographies"),
        lambda r, ts: LabelledDoc(Source.WORKSPACE_AUDIT, _workspace(
            r, ts, action="login_success", email=f"{r.choice(_USERS)}@einride-demo.tech",
            params=[{"name": "auth.travel_minutes", "value": 41},
                    {"name": "user_agent", "value": "einride-corp-vpn/2.1"}]),
            None, "same shape over corporate VPN — excluded by filter"),
        lambda r, ts: LabelledDoc(Source.WORKSPACE_AUDIT, _workspace(
            r, ts, action="login_success", email=f"{r.choice(_USERS)}@einride-demo.tech",
            params=[{"name": "auth.travel_minutes", "value": 610}]),
            None, "ten hours apart — a flight, not an impossibility"),

        # as-0004 service account key export
        lambda r, ts: LabelledDoc(Source.CLOUD_AUDIT, _cloud_audit(
            r, ts, method="google.iam.admin.v1.CreateServiceAccountKey",
            principal=f"{r.choice(_SERVICE_USERS)}@einride-demo.iam.gserviceaccount.com"),
            "as-0004-service-account-key-export", "downloadable key minted"),
        lambda r, ts: LabelledDoc(Source.CLOUD_AUDIT, _cloud_audit(
            r, ts, method="google.iam.admin.v1.CreateServiceAccountKey",
            principal="terraform-ci@einride-demo.iam.gserviceaccount.com"),
            None, "provisioning pipeline — excluded by filter"),
        lambda r, ts: LabelledDoc(Source.CLOUD_AUDIT, _cloud_audit(
            r, ts, method="google.iam.admin.v1.ListServiceAccountKeys",
            principal=f"{r.choice(_USERS)}@einride-demo.tech"),
            None, "listing keys is not exporting one"),

        # as-0005 credential stuffing
        lambda r, ts: LabelledDoc(Source.SURICATA, _suricata(
            r, ts, signature="ET SCAN authentication brute force attempt",
            src_ip=f"203.0.113.{r.randrange(2, 250)}", attempts=1840),
            "as-0005-credential-stuffing", "1840 attempts from an external source"),
        lambda r, ts: LabelledDoc(Source.SURICATA, _suricata(
            r, ts, signature="ET SCAN authentication brute force attempt",
            src_ip=f"10.12.4.{r.randrange(2, 250)}", attempts=1840),
            None, "internal scanner range — excluded"),
        lambda r, ts: LabelledDoc(Source.SURICATA, _suricata(
            r, ts, signature="ET SCAN authentication brute force attempt",
            src_ip=f"203.0.113.{r.randrange(2, 250)}", attempts=12),
            None, "twelve attempts is a typo, not a burst"),

        # as-0006 unauthorised scanning
        lambda r, ts: LabelledDoc(Source.SURICATA, _suricata(
            r, ts, signature="ET SCAN nmap scripting engine",
            src_ip=f"192.0.2.{r.randrange(2, 250)}", attempts=90),
            "as-0006-unauthorised-scanning", "scan from outside the sanctioned range"),
        lambda r, ts: LabelledDoc(Source.SURICATA, _suricata(
            r, ts, signature="ET SCAN nmap scripting engine",
            src_ip=f"10.12.5.{r.randrange(2, 250)}", attempts=90),
            None, "sanctioned scanning host"),

        # as-0007 anomalous egress
        lambda r, ts: LabelledDoc(Source.GCP_SCC, _scc(
            r, ts, host=r.choice(_HOSTS), bytes_out=8_400_000_000, baseline=210_000_000),
            "as-0007-anomalous-egress", "forty times baseline"),
        lambda r, ts: LabelledDoc(Source.GCP_SCC, _scc(
            r, ts, host=r.choice(_HOSTS), bytes_out=180_000_000, baseline=210_000_000),
            None, "ordinary day"),

        # as-0008 unsigned binary
        lambda r, ts: LabelledDoc(Source.FALCON_EDR, _edr(
            r, ts, signature_status="unsigned",
            image_file_name="/Users/r.nowak/Downloads/toolchain.bin"),
            "as-0008-unsigned-binary", "unsigned code from Downloads"),
        lambda r, ts: LabelledDoc(Source.FALCON_EDR, _edr(
            r, ts, signature_status="unsigned",
            image_file_name="/Users/r.nowak/Downloads/go-build2891/exe/main"),
            None, "local Go build — excluded by dev tooling filter"),
        lambda r, ts: LabelledDoc(Source.FALCON_EDR, _edr(
            r, ts, signature_status="signed",
            image_file_name="/Users/r.nowak/Downloads/vendor-tool"),
            None, "signed vendor tool"),
    ]


def generate_logs(n: int = 200, *, seed: int = 20260720) -> list[LabelledDoc]:
    """Reproducible stream of raw documents across all sources."""
    rng = random.Random(seed)
    scenarios = _scenarios()
    base = datetime(2026, 7, 20, 6, 0, tzinfo=timezone.utc)
    return [scenarios[i % len(scenarios)](rng, _iso(base, 3 * i)) for i in range(n)]


def malformed_docs() -> list[tuple[Source, dict[str, Any]]]:
    """Documents the parsers must reject without taking the batch down."""
    return [
        (Source.FALCON_EDR, {}),
        (Source.FALCON_EDR, {"event_id": "x"}),                     # no hostname
        (Source.WORKSPACE_AUDIT, {"actor": {"email": "a@b.c"}}),    # no id
        (Source.CLOUD_AUDIT, {"insertId": "x"}),                    # no protoPayload
        (Source.SURICATA, {"src_ip": "1.2.3.4"}),                   # no flow_id
        (Source.GCP_SCC, {"finding_but_wrong_key": {}}),
    ]
