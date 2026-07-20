from __future__ import annotations

import pytest

from alertsmith.events import LogEvent, Source
from alertsmith.models import Severity
from alertsmith.pipeline import DETECTIONS_DIR
from alertsmith.sigma import (RuleEngine, SigmaError, SigmaRule, _ConditionParser,
                              lint_rule,
                              _tokenize, load_rule, load_ruleset)


def event(**fields) -> LogEvent:
    return LogEvent(id="e1", source=Source.FALCON_EDR, timestamp="2026-07-20T06:00:00+00:00",
                    category="process", fields=fields)


def rule(detection: dict, condition: str, **over) -> SigmaRule:
    return SigmaRule(
        id=over.get("id", "t-1"), title="test", level=over.get("level", "medium"),
        logsource=over.get("logsource", {"service": "falcon-edr", "category": "process"}),
        detection=detection, condition=condition)


# --- value matching ---------------------------------------------------------

def test_exact_match_is_case_insensitive():
    r = rule({"sel": {"process.name": "LSASS.exe"}}, "sel")
    assert r.matches(event(**{"process.name": "lsass.exe"}))


def test_wildcards():
    r = rule({"sel": {"process.executable": "/Users/*/Downloads/*"}}, "sel")
    assert r.matches(event(**{"process.executable": "/Users/ab/Downloads/x.exe"}))
    assert not r.matches(event(**{"process.executable": "/Windows/x.exe"}))


def test_windows_path_needs_doubled_separators_to_keep_the_wildcard():
    r"""Sigma reads ``\*`` as an escaped literal asterisk, not separator + wildcard.

    This is the trap `lint_rule` exists to catch. Asserting the real behaviour
    here rather than the intuitive one keeps the engine honest about which of the
    two it implements.
    """
    doubled = rule({"sel": {"process.executable": "C:\\\\Users\\\\*\\\\Downloads\\\\*"}}, "sel")
    assert doubled.matches(event(**{"process.executable": r"C:\Users\ab\Downloads\x.exe"}))

    naive = rule({"sel": {"process.executable": r"C:\Users\*\Downloads\*"}}, "sel")
    assert not naive.matches(event(**{"process.executable": r"C:\Users\ab\Downloads\x.exe"}))
    # What it actually asks for: the escape consumes the separator, so the pattern
    # means C:\Users*\Downloads* with literal asterisks — a path nobody has.
    assert naive.matches(event(**{"process.executable": r"C:\Users*\Downloads*"}))


def test_contains_startswith_endswith():
    ev = event(**{"process.executable": "/usr/local/bin/tool"})
    assert rule({"s": {"process.executable|contains": "local"}}, "s").matches(ev)
    assert rule({"s": {"process.executable|startswith": "/usr"}}, "s").matches(ev)
    assert rule({"s": {"process.executable|endswith": "tool"}}, "s").matches(ev)
    assert not rule({"s": {"process.executable|endswith": "/usr"}}, "s").matches(ev)


def test_regex_modifier():
    r = rule({"s": {"process.name|re": r"\.(pdf|docx)\.exe$"}}, "s")
    assert r.matches(event(**{"process.name": "report.pdf.exe"}))
    assert not r.matches(event(**{"process.name": "report.pdf"}))


def test_list_value_is_or():
    r = rule({"s": {"process.name": ["a.exe", "b.exe"]}}, "s")
    assert r.matches(event(**{"process.name": "b.exe"}))
    assert not r.matches(event(**{"process.name": "c.exe"}))


def test_all_modifier_requires_every_value():
    r = rule({"s": {"process.command_line|contains|all": ["-enc", "-noprofile"]}}, "s")
    assert r.matches(event(**{"process.command_line": "pwsh -noprofile -enc AAA"}))
    assert not r.matches(event(**{"process.command_line": "pwsh -enc AAA"}))


def test_numeric_comparisons():
    ev = event(**{"network.attempts": 1840})
    assert rule({"s": {"network.attempts|gte": 500}}, "s").matches(ev)
    assert rule({"s": {"network.attempts|gt": 1839}}, "s").matches(ev)
    assert not rule({"s": {"network.attempts|lt": 500}}, "s").matches(ev)


def test_cidr_modifier():
    assert rule({"s": {"source.ip|cidr": "10.12.4.0/24"}}, "s").matches(
        event(**{"source.ip": "10.12.4.9"}))
    assert not rule({"s": {"source.ip|cidr": "10.12.4.0/24"}}, "s").matches(
        event(**{"source.ip": "10.12.5.9"}))


def test_cidr_with_garbage_address_does_not_raise():
    assert not rule({"s": {"source.ip|cidr": "10.0.0.0/8"}}, "s").matches(
        event(**{"source.ip": "not-an-ip"}))


def test_null_matches_absent_field():
    assert rule({"s": {"process.target": None}}, "s").matches(event())
    assert not rule({"s": {"process.target": None}}, "s").matches(
        event(**{"process.target": "lsass.exe"}))


def test_missing_field_does_not_match_a_value():
    assert not rule({"s": {"process.name": "x.exe"}}, "s").matches(event())


def test_escaped_wildcard_is_literal():
    r = rule({"s": {"process.command_line": r"cmd \* literal"}}, "s")
    assert r.matches(event(**{"process.command_line": "cmd * literal"}))
    assert not r.matches(event(**{"process.command_line": "cmd anything literal"}))


# --- conditions -------------------------------------------------------------

def _cond(expr: str, **results: bool) -> bool:
    return _ConditionParser(_tokenize(expr), results).parse()


def test_condition_boolean_algebra():
    assert _cond("a and b", a=True, b=True)
    assert not _cond("a and b", a=True, b=False)
    assert _cond("a or b", a=False, b=True)
    assert _cond("a and not b", a=True, b=False)
    assert not _cond("a and not b", a=True, b=True)


def test_condition_parentheses_override_precedence():
    assert _cond("(a or b) and c", a=False, b=True, c=True)
    assert not _cond("(a or b) and c", a=False, b=True, c=False)
    # Without parentheses, and binds tighter.
    assert _cond("a or b and c", a=True, b=True, c=False)


def test_condition_quantifiers():
    assert _cond("1 of filter_*", filter_a=False, filter_b=True)
    assert not _cond("1 of filter_*", filter_a=False, filter_b=False)
    assert _cond("all of filter_*", filter_a=True, filter_b=True)
    assert not _cond("all of filter_*", filter_a=True, filter_b=False)
    assert _cond("all of them", a=True, b=True)


def test_condition_not_with_quantifier():
    assert _cond("sel and not 1 of filter_*", sel=True, filter_a=False, filter_b=False)
    assert not _cond("sel and not 1 of filter_*", sel=True, filter_a=True, filter_b=False)


def test_unknown_identifier_is_an_error():
    with pytest.raises(SigmaError, match="unknown search identifier"):
        _cond("nope", sel=True)


def test_quantifier_matching_nothing_is_an_error():
    with pytest.raises(SigmaError, match="matched no search identifiers"):
        _cond("1 of missing_*", sel=True)


def test_unbalanced_parenthesis_is_an_error():
    with pytest.raises(SigmaError):
        _cond("(a and b", a=True, b=True)


# --- logsource --------------------------------------------------------------

def test_logsource_gates_evaluation():
    r = rule({"s": {"process.name": "x"}}, "s",
             logsource={"service": "suricata", "category": "network"})
    assert not r.matches(event(**{"process.name": "x"}))


# --- loading ----------------------------------------------------------------

def test_shipped_ruleset_loads():
    rules = load_ruleset(DETECTIONS_DIR)
    assert len(rules) >= 8
    assert all(r.title and r.condition and r.detection for r in rules)


def test_shipped_rules_have_metadata_a_reviewer_needs():
    for r in load_ruleset(DETECTIONS_DIR):
        assert r.level.lower() in {"informational", "low", "medium", "high", "critical"}, r.id
        assert r.severity in Severity, r.id
        assert r.falsepositives, f"{r.id} documents no false positives"
        assert r.tags, f"{r.id} carries no ATT&CK tags"


def test_rule_ids_are_unique():
    rules = load_ruleset(DETECTIONS_DIR)
    assert len({r.id for r in rules}) == len(rules)


def test_rule_without_condition_is_rejected(tmp_path):
    path = tmp_path / "bad.yml"
    path.write_text("title: x\nlogsource: {service: falcon-edr}\ndetection:\n  sel:\n    a: b\n")
    with pytest.raises(SigmaError, match="no condition"):
        load_rule(path)


def test_rule_without_detection_is_rejected(tmp_path):
    path = tmp_path / "bad.yml"
    path.write_text("title: x\nlogsource: {service: falcon-edr}\n")
    with pytest.raises(SigmaError, match="missing required key"):
        load_rule(path)


def test_lint_catches_the_dead_windows_rule(tmp_path):
    path = tmp_path / "dead.yml"
    path.write_text(
        "title: dead on arrival\n"
        "id: dead-1\n"
        "logsource: {service: falcon-edr, category: process}\n"
        "detection:\n"
        "  sel:\n"
        "    process.executable: 'C:\\Users\\*\\Downloads\\*'\n"
        "  condition: sel\n",
        encoding="utf-8")

    problems = lint_rule(load_rule(path))
    assert problems and "escaped wildcard" in problems[0]

    with pytest.raises(SigmaError, match="ruleset lint failed"):
        load_ruleset(tmp_path)
    assert load_ruleset(tmp_path, strict=False)


def test_shipped_ruleset_passes_lint():
    assert [p for r in load_ruleset(DETECTIONS_DIR) for p in lint_rule(r)] == []


def test_engine_runs_over_events():
    engine = RuleEngine.from_directory(DETECTIONS_DIR)
    ev = event(**{"process.target": "C:\\Windows\\System32\\lsass.exe",
                  "process.name": "rundll32.exe", "host.name": "srv-core-01"})
    hits = engine.match(ev)
    assert any(r.id == "as-0001-lsass-credential-access" for r in hits)
