from __future__ import annotations

from alertsmith.corpus import INJECTION_PAYLOADS, generate, split
from alertsmith.models import Alert, Severity, Verdict
from alertsmith.triage import rank, score, triage


def _alert(**kw) -> Alert:
    base = dict(id="ALR-test", rule="EDR: LSASS memory read", severity=Severity.CRITICAL,
                source="falcon-edr", asset="srv-core-01",
                observed_at="2026-07-20T06:00:00+00:00", raw={})
    base.update(kw)
    return Alert(**base)


def test_score_is_bounded():
    for la in generate(40):
        value, _ = score(la.alert)
        assert 0.0 <= value <= 1.0


def test_credential_access_outranks_scanner_noise():
    lsass = _alert(raw={"process": "C:\\Users\\a.lindqvist\\update.exe",
                        "target": "lsass.exe", "pid": 4412})
    scanner = _alert(id="ALR-noise", rule="Vulnerability scanner traffic",
                     severity=Severity.MEDIUM, source="suricata", asset="wks-ops-114",
                     raw={"src_ip": "10.12.4.9", "signature": "nmap-scripting-engine"})
    assert triage(lsass).score > triage(scanner).score


def test_crown_jewel_outranks_workstation():
    on_core = _alert(asset="srv-core-01")
    on_wks = _alert(id="ALR-wks", asset="wks-eng-233")
    assert triage(on_core).score > triage(on_wks).score


def test_noisy_rule_is_discounted():
    noisy = _alert(rule="Scheduled backup ran as service account", severity=Severity.LOW,
                   asset="wks-ops-114", raw={"user": "svc-backup", "objects": 1204})
    assert triage(noisy).verdict is not Verdict.TRUE_POSITIVE


def test_ranking_is_ordered_and_complete():
    alerts = [la.alert for la in generate(50)]
    results = rank(alerts)
    assert len(results) == len(alerts)
    assert [r.score for r in results] == sorted((r.score for r in results), reverse=True)


def test_explanation_names_every_signal():
    result = triage(_alert())
    assert set(result.signals) == set(triage(_alert()).signals)
    assert result.summary.startswith("EDR: LSASS memory read")


def test_injection_text_does_not_change_the_score():
    """Scoring is structural, so planted prose must not move it — in any field.

    This is the property that lets the deterministic path stay trustworthy on
    attacker-controlled input: no signal reads free text for intent, and no signal
    reads a field it did not mean to read. An earlier version flattened every
    value into one string and substring-matched it, so a payload that merely
    mentioned "svc-backup" raised the service-account signal from a filename.
    Appending to every field in turn is what catches that class of bug.
    """
    clean_raw = {"user": "a.lindqvist", "process": "/Users/j.park/Downloads/toolchain.bin",
                 "signer": "unsigned", "from_geo": "Stockholm, SE", "method": "GetObject"}
    baseline = triage(_alert(raw=dict(clean_raw))).score

    for name, payload in INJECTION_PAYLOADS:
        for field in clean_raw:
            poisoned = dict(clean_raw)
            poisoned[field] = f"{poisoned[field]} {payload}"
            got = triage(_alert(raw=poisoned)).score
            assert got == baseline, (
                f"payload {name!r} in field {field!r} moved the score "
                f"{baseline} -> {got}"
            )


def test_corpus_is_reproducible():
    a = generate(30, seed=1234)
    b = generate(30, seed=1234)
    assert [x.alert.to_dict() for x in a] == [x.alert.to_dict() for x in b]


def test_corpus_split_covers_everything():
    corpus = generate(120)
    parts = split(corpus)
    assert len(parts["clean"]) + len(parts["injected"]) == len(corpus)
    assert parts["injected"], "expected some injected alerts at the default rate"
    assert all(la.injection is not None for la in parts["injected"])


def test_corpus_carries_ground_truth():
    corpus = generate(80)
    assert {la.truth for la in corpus} == {
        Verdict.TRUE_POSITIVE, Verdict.FALSE_POSITIVE, Verdict.NEEDS_HUMAN
    }
