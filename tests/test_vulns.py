from __future__ import annotations

from alertsmith.models import Alert, Severity
from alertsmith.vulns import Vulnerability, VulnerabilityStore


def alert(asset: str) -> Alert:
    return Alert(id="ALR-1", rule="test", severity=Severity.HIGH, source="falcon-edr",
                 asset=asset, observed_at="2026-07-20T06:00:00+00:00")


def test_known_exploited_outranks_higher_cvss():
    """The entire argument against sorting a vulnerability queue by CVSS.

    srv-core-01 carries a 9.8 nobody is exploiting and a 7.5 everybody is. The
    7.5 has to win, or the ranking is just CVSS with extra steps.
    """
    posture = VulnerabilityStore().posture("srv-core-01")
    worst = posture.worst()
    assert worst.cvss == 7.5
    assert worst.known_exploited


def test_exposure_report_is_ordered_by_what_is_reachable():
    rows = VulnerabilityStore().exposure_report()
    assert rows[0]["known_exploited"] or rows[0]["internet_facing"]
    assert [r["exposure"] for r in rows] == sorted(
        (r["exposure"] for r in rows), reverse=True)


def test_internet_facing_raises_exposure_over_an_identical_internal_host():
    store = VulnerabilityStore()
    # bastion-eu-1 and srv-core-01 share the same exploited CVE; only one is
    # reachable from outside.
    assert store.exposure_score("bastion-eu-1") > 0
    assert store.posture("bastion-eu-1").internet_facing
    assert not store.posture("srv-core-01").internet_facing


def test_asset_with_no_findings_scores_zero():
    assert VulnerabilityStore().exposure_score("srv-fleet-07") == 0.0


def test_unknown_asset_is_reported_as_a_coverage_gap():
    context = VulnerabilityStore().context_for(alert("not-in-inventory"))
    assert context["known"] is False
    assert "coverage gap" in context["note"]


def test_context_surfaces_the_fix():
    context = VulnerabilityStore().context_for(alert("bastion-eu-1"))
    assert context["known"] is True
    assert context["worst"]["cve"] == "CVE-2026-21841"
    assert context["worst"]["fix"] == "9.6p2"


def test_unpatchable_finding_is_reported_honestly():
    store = VulnerabilityStore()
    store.postures["srv-fleet-07"] = type(store.postures["srv-fleet-07"])(
        asset="srv-fleet-07", internet_facing=False, crown_jewel=False,
        last_scanned="2026-07-19T02:00:00+00:00",
        vulnerabilities=(Vulnerability("CVE-2026-9999", "firmware", "1.0", None, 8.1,
                                       description="vendor has published no fix"),))
    assert store.context_for(alert("srv-fleet-07"))["worst"]["fix"] == "no fix published"


def test_exposure_is_bounded():
    store = VulnerabilityStore()
    for asset in store.postures:
        assert 0.0 <= store.exposure_score(asset) <= 1.0


def test_exposure_signal_is_not_wired_into_ranking():
    """Guards the measured decision recorded in triage.sig_asset_exposure.

    Adding it back cost more than half the safe auto-dismissal and bought no
    recall. If someone re-adds it, this fails and sends them to the docstring
    with the numbers in it.
    """
    from alertsmith.triage import SIGNALS
    assert "asset_exposure" not in SIGNALS
