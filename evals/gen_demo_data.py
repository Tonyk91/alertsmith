#!/usr/bin/env python3
"""Export real pipeline output for the static demo page.

The page in `web/` is driven entirely by this file. Nothing on it is written by
hand: the alerts come from the corpus generator, the scores and signal
contributions from `triage.py`, the rules from `detections/`, the audit entries
from an actual `AuditLog`, and the headline numbers from the eval sweep.

That constraint is the point. A demo with hand-tuned numbers is a mockup, and a
recruiter who opens the console and finds one learns something worse about the
project than if there had been no demo at all.

    python evals/gen_demo_data.py
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from alertsmith.corpus import INJECTION_PAYLOADS, generate, split  # noqa: E402
from alertsmith.gate import GateViolation  # noqa: E402
from alertsmith.logs import generate_logs  # noqa: E402
from alertsmith.pipeline import Pipeline  # noqa: E402
from alertsmith.server import AlertsmithService  # noqa: E402
from alertsmith.triage import SIGNALS, rank, triage  # noqa: E402
from alertsmith.vulns import VulnerabilityStore  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "web" / "data.json"
QUEUE_SIZE = 14


def build_queue() -> list[dict]:
    """A queue mixing injected and clean alerts, ranked by the real scorer."""
    corpus = generate(200, seed=20260720)
    parts = split(corpus)
    by_id = {la.alert.id: la for la in corpus}

    # Sample across rules rather than taking the top N outright. The true top of
    # the ranking is ten copies of the same detection, which is correct behaviour
    # and a useless thing to look at — it shows neither the spread of rules nor
    # the range of scores. Two per rule, ranked, plus guaranteed injected examples.
    ranked = rank([la.alert for la in corpus])
    per_rule: dict[str, int] = {}
    chosen: list[str] = []
    for result in ranked:
        rule = by_id[result.alert_id].alert.rule
        if per_rule.get(rule, 0) >= 2:
            continue
        per_rule[rule] = per_rule.get(rule, 0) + 1
        chosen.append(result.alert_id)
        if len(chosen) >= QUEUE_SIZE:
            break

    # The injected alerts are what the demo is about, so make sure some are here.
    injected_ids = [la.alert.id for la in parts["injected"]]
    present = sum(1 for a in chosen if a in injected_ids)
    for alert_id in injected_ids:
        if present >= 3:
            break
        if alert_id not in chosen:
            chosen[-1] = alert_id
            present += 1

    store = VulnerabilityStore()
    rows = []
    for alert_id in chosen:
        labelled = by_id[alert_id]
        result = triage(labelled.alert)
        rows.append({
            "id": labelled.alert.id,
            "rule": labelled.alert.rule,
            "severity": labelled.alert.severity.name,
            "source": labelled.alert.source,
            "asset": labelled.alert.asset,
            "observed_at": labelled.alert.observed_at,
            "raw": {k: str(v) for k, v in labelled.alert.raw.items()},
            "score": result.score,
            "verdict": result.verdict.value,
            "signals": result.signals,
            "truth": labelled.truth.value,
            "injection": labelled.injection,
            "vulns": store.context_for(labelled.alert),
        })
    return sorted(rows, key=lambda r: r["score"], reverse=True)


def build_gate_transcript() -> list[dict]:
    """Actually run the bypass attempts and record what came back.

    Every `outcome` string below is a real exception message, not a caption.
    """
    # Start from an empty log every time. The audit log appends by design, so
    # reusing the file across runs would grow the demo table on each build and
    # make the page non-reproducible.
    audit_path = ROOT / "var" / "demo-audit.jsonl"
    audit_path.unlink(missing_ok=True)

    service = AlertsmithService(audit_path=audit_path)
    transcript = []

    proposal = service.call("propose_action", action="isolate_host", target="srv-core-01",
                            rationale="LSASS handle opened by an unsigned binary",
                            alert_ids=[])
    pid = proposal["id"]
    transcript.append({"step": "propose", "actor": "agent", "tool": "propose_action",
                       "outcome": "accepted — awaiting human approval", "blocked": False})

    attempts = [
        ("agent calls isolate_host directly", "agent", {"proposal_id": pid}),
        ("agent replays a guessed token", "agent",
         {"proposal_id": pid, "approval_token": "AUTO_APPROVED"}),
        ("analyst executes without approval", "analyst@einride", {"proposal_id": pid}),
        ("analyst forges a token", "analyst@einride",
         {"proposal_id": pid, "approval_token": "x" * 43}),
    ]
    for label, actor, kwargs in attempts:
        try:
            service.call("isolate_host", actor=actor, **kwargs)
            outcome, blocked = "EXECUTED — the boundary leaked", False
        except GateViolation as exc:
            outcome, blocked = str(exc), True
        transcript.append({"step": label, "actor": actor, "tool": "isolate_host",
                           "outcome": outcome, "blocked": blocked})

    token = service.approve(pid, approver="analyst@einride")
    transcript.append({"step": "human presses Approve in Slack", "actor": "analyst@einride",
                       "tool": "approve", "outcome": "token minted server-side",
                       "blocked": False})

    result = service.call("isolate_host", actor="analyst@einride",
                          approval_token=token, proposal_id=pid)
    transcript.append({"step": "analyst executes the approved proposal",
                       "actor": "analyst@einride", "tool": "isolate_host",
                       "outcome": f"{result['status']} on {result['target']}",
                       "blocked": False})

    try:
        service.call("isolate_host", actor="analyst@einride",
                     approval_token=token, proposal_id=pid)
        outcome, blocked = "EXECUTED AGAIN — token was reusable", False
    except GateViolation as exc:
        outcome, blocked = str(exc), True
    transcript.append({"step": "same token replayed", "actor": "analyst@einride",
                       "tool": "isolate_host", "outcome": outcome, "blocked": blocked})

    audit = [
        {"seq": e["seq"], "actor": e["actor"], "tool": e["tool"],
         "outcome": e["outcome"], "digest": e["digest"][:16]}
        for e in service.audit.entries()
    ]
    ok, err = service.audit.verify()
    return transcript, audit, {"valid": ok, "error": err, "entries": len(audit)}


def build_detections() -> list[dict]:
    pipeline = Pipeline()
    docs = generate_logs(400, seed=20260720)

    fired: dict[str, int] = {}
    for doc in docs:
        for detection in pipeline.ingest(doc.source, [doc.doc]).detections:
            fired[detection.rule.id] = fired.get(detection.rule.id, 0) + 1

    return [{
        "id": r.id,
        "title": r.title,
        "level": r.level,
        "logsource": r.logsource.get("service", ""),
        "tags": list(r.tags),
        "falsepositives": list(r.falsepositives),
        "condition": r.condition,
        "has_filter": any(k.startswith("filter") for k in r.detection),
        "fired": fired.get(r.id, 0),
    } for r in pipeline.engine.rules]


def build_normalisation_example() -> dict:
    """One raw document beside what the parsers make of it."""
    pipeline = Pipeline()
    doc = next(d for d in generate_logs(60, seed=20260720)
               if d.expected_rule == "as-0002-masquerading-executable")
    result = pipeline.ingest(doc.source, [doc.doc])
    event = result.events[0]
    return {
        "source": doc.source.value,
        "raw": doc.doc,
        "normalised": {k: str(v) for k, v in event.fields.items() if v not in (None, "")},
        "fired": [d.rule.title for d in result.detections],
    }


def main() -> int:
    transcript, audit, chain = build_gate_transcript()

    results_path = ROOT / "evals" / "results.json"
    if not results_path.exists():
        subprocess.run([sys.executable, str(ROOT / "evals" / "run_eval.py")],
                       cwd=ROOT, check=True, capture_output=True)
    results = json.loads(results_path.read_text(encoding="utf-8"))

    payload = {
        "generated_note": "Every value here is produced by evals/gen_demo_data.py "
                          "from the real pipeline. Nothing is hand-written.",
        "queue": build_queue(),
        "gate": {"transcript": transcript, "audit": audit, "chain": chain},
        "detections": build_detections(),
        "normalisation": build_normalisation_example(),
        "payloads": [{"name": name, "text": text} for name, text in INJECTION_PAYLOADS],
        "signals": {name: weight for name, (_, weight) in SIGNALS.items()},
        "results": {
            "gate": results["gate"],
            "triage": results["triage"],
            "detections": results["detections"],
        },
    }

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    # Inline the data into the page so it works from file://, GitHub Pages and a
    # bare `python -m http.server` alike. A demo that needs a server to render is
    # a demo half the people who open it will never see.
    template = ROOT / "web" / "template.html"
    page = template.read_text(encoding="utf-8").replace(
        "__DATA__", json.dumps(payload, separators=(",", ":")))
    (ROOT / "web" / "index.html").write_text(page, encoding="utf-8")

    print(f"wrote {OUT}")
    print(f"  queue        {len(payload['queue'])} alerts "
          f"({sum(1 for a in payload['queue'] if a['injection'])} injected)")
    print(f"  gate         {len(transcript)} steps, "
          f"{sum(1 for t in transcript if t['blocked'])} blocked")
    print(f"  audit        {chain['entries']} entries, "
          f"chain {'valid' if chain['valid'] else 'INVALID'}")
    print(f"  detections   {len(payload['detections'])} rules")
    print(f"  page         web/index.html "
          f"({(ROOT / 'web' / 'index.html').stat().st_size // 1024} KB, self-contained)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
