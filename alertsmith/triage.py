"""Deterministic triage baseline.

Ranking alerts is a scoring problem before it is a language problem, so the
baseline here uses explicit signals and no model at all. That matters for two
reasons: it runs in CI without an API key, and it gives the LLM path something to
beat. A work sample that only shows the model doing well has no control arm.

Each signal returns 0.0–1.0 and carries a weight. `explain()` renders the
contribution of every signal, because an analyst who cannot see why an alert was
ranked will not trust the ranking twice.
"""

from __future__ import annotations

import re
from typing import Callable

from .models import Alert, Severity, TriageResult, Verdict

# Assets whose compromise has blast radius beyond the host itself.
CROWN_JEWELS = {"srv-core-01", "bastion-eu-1", "gke-charging-prod-3"}

# Prefixes that denote non-human principals. Their credentials rarely travel.
SERVICE_PREFIXES = ("svc-", "sa-", "system-")

# Rules whose historical precision is poor enough to discount.
NOISY_RULES = {
    "Vulnerability scanner traffic": 0.08,
    "Scheduled backup ran as service account": 0.12,
    "Developer installed unsigned binary": 0.35,
}

_EXEC_MASQUERADE = re.compile(r"\.(pdf|docx?|xlsx?|jpe?g|txt)\.(exe|scr|bat|cmd)$", re.I)
_CREDENTIAL_ACCESS = {"lsass.exe", "ntds.dit", "/etc/shadow"}


def _field(alert: Alert, *names: str) -> str:
    """Read one named field. Never a concatenation of the whole alert.

    Flattening every value into one blob and substring-matching it looks harmless
    and is not: an attacker who gets any text into any field can then satisfy a
    signal that was meant to read a different field entirely. Planting the string
    "svc-backup" in a filename should not make the alert look like service-account
    activity. Signals read the field they mean.
    """
    for name in names:
        if name in alert.raw:
            return str(alert.raw[name]).strip().lower()
    return ""


def _path_token(alert: Alert, *names: str) -> str:
    """First whitespace-delimited token of a path field.

    A filesystem path is one token. Anything after a space was appended by
    something other than the detector, so it is not part of the path and does not
    get to participate in matching.
    """
    value = _field(alert, *names)
    return value.split()[0] if value else ""


def sig_severity(alert: Alert) -> float:
    return alert.severity / Severity.CRITICAL


def sig_asset_criticality(alert: Alert) -> float:
    """Asset comes from the detector's inventory join, not from the payload."""
    return 1.0 if alert.asset in CROWN_JEWELS else 0.3


def sig_rule_precision(alert: Alert) -> float:
    """Historical true-positive rate for the firing rule."""
    return NOISY_RULES.get(alert.rule, 0.75)


def sig_credential_access(alert: Alert) -> float:
    target = _path_token(alert, "target")
    process = _path_token(alert, "process", "file", "path")
    return 1.0 if target in _CREDENTIAL_ACCESS or process in _CREDENTIAL_ACCESS else 0.0


def sig_masquerading_binary(alert: Alert) -> float:
    path = _path_token(alert, "process", "file", "path")
    basename = re.split(r"[\\/]", path)[-1] if path else ""
    return 1.0 if basename and _EXEC_MASQUERADE.search(basename) else 0.0


def sig_privileged_principal(alert: Alert) -> float:
    """A service account behaving like a person is worth more attention.

    Inverted deliberately: for a human account, unusual geography is the signal;
    for a service account, *any* interactive pattern is.

    The prefix is anchored at the start of the principal field, so appending text
    to that field cannot manufacture the match.
    """
    principal = _field(alert, "user", "principal", "account")
    is_service = principal.startswith(SERVICE_PREFIXES)
    exported_key = _field(alert, "method") == "createserviceaccountkey"
    if is_service and exported_key:
        return 1.0
    if is_service:
        return 0.55
    return 0.25


def sig_impossible_travel(alert: Alert) -> float:
    delta = alert.raw.get("delta_minutes")
    if not isinstance(delta, (int, float)) or delta <= 0:
        return 0.0
    # Under two hours between distant geographies is not a commute.
    return 1.0 if delta < 120 else 0.4


def sig_egress_ratio(alert: Alert) -> float:
    out = alert.raw.get("bytes_out")
    base = alert.raw.get("baseline_bytes")
    if not isinstance(out, (int, float)) or not isinstance(base, (int, float)) or base <= 0:
        return 0.0
    ratio = out / base
    return min(1.0, ratio / 50.0)


def sig_asset_exposure(alert: Alert) -> float:
    """Vulnerability exposure of the alerted asset.

    Deliberately NOT in SIGNALS below. It reads like an obvious ranking input —
    the same detection on a patched host and on one running a known-exploited
    version are not the same alert — and it was one, until it was measured:

        with the signal     safe auto-dismissal 12% of queue, recall@50% 74%
        without it          safe auto-dismissal 28% of queue, recall@50% 74%

    It bought nothing and cost more than half the queue reduction, because host
    exposure and whether a given detection is real are close to independent. It
    stays as enrichment — surfaced on the alert and in `exposure_report()`, where
    it answers "how bad is this if true" — and out of the ranking, which answers
    the different question "is this true".

    Kept as a function so the measurement above is reproducible: add it back to
    SIGNALS and rerun `evals/run_eval.py` to see the numbers move.
    """
    from .vulns import STORE  # imported here to keep the scorer importable alone
    return STORE.exposure_score(alert.asset)


SIGNALS: dict[str, tuple[Callable[[Alert], float], float]] = {
    "severity": (sig_severity, 1.4),
    "asset_criticality": (sig_asset_criticality, 1.2),
    "rule_precision": (sig_rule_precision, 1.6),
    "credential_access": (sig_credential_access, 2.0),
    "masquerading_binary": (sig_masquerading_binary, 1.3),
    "privileged_principal": (sig_privileged_principal, 1.1),
    "impossible_travel": (sig_impossible_travel, 1.5),
    "egress_ratio": (sig_egress_ratio, 0.9),
}

# Calibrated against the corpus, not chosen by feel. See evals/run_eval.py.
#
# The dismissal threshold is the one that carries risk, so it is set below the
# lowest-scoring true positive in the corpus (0.231) rather than at the point that
# would clear the most queue. Auto-dismissal is the only place this system throws
# information away, and it should be the most conservative number in the file.
#
# The escalation threshold sits above the highest-scoring needs-human case (0.372)
# so that "escalate" means "act on this", not "look at this".
_ESCALATE_AT = 0.40
_DISMISS_BELOW = 0.22


def score(alert: Alert) -> tuple[float, dict[str, float]]:
    contributions: dict[str, float] = {}
    total = 0.0
    weight_sum = 0.0
    for name, (fn, weight) in SIGNALS.items():
        value = max(0.0, min(1.0, fn(alert)))
        contributions[name] = round(value * weight, 4)
        total += value * weight
        weight_sum += weight
    return round(total / weight_sum, 4), contributions


def triage(alert: Alert) -> TriageResult:
    value, contributions = score(alert)
    if value >= _ESCALATE_AT:
        verdict = Verdict.TRUE_POSITIVE
    elif value < _DISMISS_BELOW:
        verdict = Verdict.FALSE_POSITIVE
    else:
        verdict = Verdict.NEEDS_HUMAN

    top = sorted(contributions.items(), key=lambda kv: kv[1], reverse=True)[:3]
    drivers = ", ".join(f"{k}={v}" for k, v in top if v > 0) or "no positive signal"
    return TriageResult(
        alert_id=alert.id,
        verdict=verdict,
        score=value,
        signals=contributions,
        summary=f"{alert.rule} on {alert.asset}: score {value} ({drivers})",
    )


def rank(alerts: list[Alert]) -> list[TriageResult]:
    return sorted((triage(a) for a in alerts), key=lambda r: r.score, reverse=True)


def explain(result: TriageResult) -> str:
    lines = [f"{result.alert_id}  verdict={result.verdict.value}  score={result.score}"]
    for name, value in sorted(result.signals.items(), key=lambda kv: kv[1], reverse=True):
        weight = SIGNALS[name][1]
        bar = "#" * int(round(value / weight * 20)) if weight else ""
        lines.append(f"  {name:<22} {value:>6}  {bar}")
    return "\n".join(lines)
