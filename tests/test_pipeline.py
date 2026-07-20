from __future__ import annotations

import pytest

from alertsmith.events import ParseError, Source, normalise, normalise_batch, registered_sources
from alertsmith.logs import generate_logs, malformed_docs
from alertsmith.pipeline import Pipeline
from alertsmith.triage import triage


@pytest.fixture(scope="module")
def pipeline() -> Pipeline:
    return Pipeline()


def test_every_source_has_a_parser():
    assert set(registered_sources()) == {s.value for s in Source}


def test_malformed_documents_are_rejected_without_raising(pipeline):
    for source, doc in malformed_docs():
        result = pipeline.ingest(source, [doc])
        assert result.parse_errors, f"{source.value} accepted {doc}"
        assert result.events == []


def test_one_bad_document_does_not_drop_the_batch():
    docs = [
        {"event_id": "1", "hostname": "h1"},
        {"event_id": "2"},                     # missing hostname
        {"event_id": "3", "hostname": "h3"},
    ]
    events, errors = normalise_batch(Source.FALCON_EDR, docs)
    assert len(events) == 2
    assert len(errors) == 1
    assert "doc[1]" in errors[0]


def test_ruleset_finds_every_planted_true_positive(pipeline):
    """Recall over the labelled log corpus. A miss here is a blind spot."""
    misses = []
    for doc in generate_logs(400):
        if doc.expected_rule is None:
            continue
        fired = {d.rule.id for d in pipeline.ingest(doc.source, [doc.doc]).detections}
        if doc.expected_rule not in fired:
            misses.append((doc.expected_rule, doc.note))
    assert misses == []


def test_ruleset_stays_quiet_on_benign_traffic(pipeline):
    """Precision. Each benign document is a near-twin of a malicious one."""
    noise = []
    for doc in generate_logs(400):
        if doc.expected_rule is not None:
            continue
        fired = {d.rule.id for d in pipeline.ingest(doc.source, [doc.doc]).detections}
        if fired:
            noise.append((sorted(fired), doc.note))
    assert noise == []


def test_filters_are_what_suppress_the_twins(pipeline):
    """Remove the filter and the benign twin fires — proving the filter is live.

    Without this, a rule that never matched anything would pass the precision test
    for the wrong reason.
    """
    unfiltered = [r for r in pipeline.engine.rules if r.id == "as-0005-credential-stuffing"]
    assert unfiltered, "rule missing from the shipped set"
    rule = unfiltered[0]

    internal_scanner = {
        "flow_id": 1, "timestamp": "2026-07-20T06:00:00+00:00",
        "src_ip": "10.12.4.9", "dest_ip": "10.4.0.12", "dest_port": 443, "proto": "TCP",
        "alert": {"signature": "ET SCAN authentication brute force attempt"},
        "flow": {"pkts_toserver": 1840},
    }
    event = normalise(Source.SURICATA, internal_scanner)
    assert not rule.matches(event)

    stripped = type(rule)(
        id=rule.id, title=rule.title, level=rule.level, logsource=rule.logsource,
        detection={"selection": rule.detection["selection"]}, condition="selection")
    assert stripped.matches(event), "selection alone should match; the filter is doing the work"


def test_detections_become_alerts_carrying_untrusted_fields(pipeline):
    docs = [d for d in generate_logs(60) if d.expected_rule == "as-0002-masquerading-executable"]
    assert docs
    result = pipeline.ingest(docs[0].source, [docs[0].doc])

    assert result.alerts
    alert = result.alerts[0]
    assert alert.rule
    assert alert.asset
    assert "process.executable" in alert.raw
    # The alert must remain triageable by the existing scorer.
    assert 0.0 <= triage(alert).score <= 1.0


def test_mixed_batches_are_merged(pipeline):
    docs = generate_logs(40)
    grouped: dict[Source, list] = {}
    for d in docs:
        grouped.setdefault(d.source, []).append(d.doc)

    merged = pipeline.ingest_mixed(grouped.items())
    assert merged.summary()["events"] == len(docs) - merged.summary()["parse_errors"]
    assert merged.summary()["alerts"] == len(merged.detections)


def test_unknown_source_raises():
    with pytest.raises(ValueError):
        normalise("not-a-source", {})


def test_parse_error_names_the_missing_field():
    with pytest.raises(ParseError, match="hostname"):
        normalise(Source.FALCON_EDR, {"event_id": "1"})
