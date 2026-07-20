"""Vulnerability posture, and what it is for.

A vulnerability scanner produces a list nobody can finish. Ranking that list by
CVSS alone reproduces the same problem one column over, because CVSS describes how
bad a flaw would be if exploited, not whether anything is exploiting it here.

Two uses, both implemented below:

  1. Enrich an alert. A detection on a host that is running something known
     exploitable is a different alert from the same detection on a patched host,
     and the analyst should not have to go and look that up.
  2. Rank exposure. `exposure_report()` orders assets by what an attacker could
     actually do today — known-exploited first, internet-reachable next, crown
     jewels above workstations — rather than by count of findings.

The catalogue here is small and synthetic. The ranking logic is not: it is the
same ordering a real programme applies, and it is what the accompanying tests
assert.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from .models import Alert


@dataclass(frozen=True)
class Vulnerability:
    cve: str
    package: str
    installed_version: str
    fixed_version: str | None
    cvss: float
    known_exploited: bool = False   # CISA KEV or equivalent
    exploit_public: bool = False    # weaponised code exists, not yet observed here
    description: str = ""

    @property
    def patchable(self) -> bool:
        return self.fixed_version is not None


@dataclass(frozen=True)
class AssetPosture:
    asset: str
    internet_facing: bool
    crown_jewel: bool
    vulnerabilities: tuple[Vulnerability, ...] = ()
    last_scanned: str = ""

    def worst(self) -> Vulnerability | None:
        if not self.vulnerabilities:
            return None
        return max(self.vulnerabilities, key=_urgency)


def _urgency(v: Vulnerability) -> tuple[int, int, float]:
    """Ordering key. Observed exploitation beats theoretical severity, always."""
    return (2 if v.known_exploited else 0, 1 if v.exploit_public else 0, v.cvss)


# A stand-in for the scanner's output. Deliberately includes a 9.8 that nobody is
# exploiting alongside a 7.5 that everybody is, because that pair is the entire
# argument for not sorting by CVSS.
CATALOGUE: dict[str, AssetPosture] = {
    "srv-core-01": AssetPosture(
        asset="srv-core-01", internet_facing=False, crown_jewel=True,
        last_scanned="2026-07-19T02:00:00+00:00",
        vulnerabilities=(
            Vulnerability("CVE-2026-21841", "openssh-server", "9.3p1", "9.6p2", 7.5,
                          known_exploited=True, exploit_public=True,
                          description="Pre-auth resource exhaustion, exploited in the wild"),
            Vulnerability("CVE-2026-10022", "glibc", "2.36", "2.39", 9.8,
                          description="Heap overflow; no public exploit observed"),
        )),
    "bastion-eu-1": AssetPosture(
        asset="bastion-eu-1", internet_facing=True, crown_jewel=True,
        last_scanned="2026-07-19T02:00:00+00:00",
        vulnerabilities=(
            Vulnerability("CVE-2026-21841", "openssh-server", "9.3p1", "9.6p2", 7.5,
                          known_exploited=True, exploit_public=True,
                          description="Pre-auth resource exhaustion, exploited in the wild"),
        )),
    "gke-charging-prod-3": AssetPosture(
        asset="gke-charging-prod-3", internet_facing=True, crown_jewel=True,
        last_scanned="2026-07-18T02:00:00+00:00",
        vulnerabilities=(
            Vulnerability("CVE-2026-3117", "containerd", "1.7.11", "1.7.18", 8.6,
                          exploit_public=True,
                          description="Container escape via crafted image layer"),
        )),
    "wks-eng-233": AssetPosture(
        asset="wks-eng-233", internet_facing=False, crown_jewel=False,
        last_scanned="2026-07-19T02:00:00+00:00",
        vulnerabilities=(
            Vulnerability("CVE-2026-0455", "chrome", "129.0.1", "131.0.4", 8.8,
                          description="Renderer UAF; requires user interaction"),
        )),
    "srv-fleet-07": AssetPosture(
        asset="srv-fleet-07", internet_facing=False, crown_jewel=False,
        last_scanned="2026-07-19T02:00:00+00:00", vulnerabilities=()),
    "wks-ops-114": AssetPosture(
        asset="wks-ops-114", internet_facing=False, crown_jewel=False,
        last_scanned="2026-06-02T02:00:00+00:00",  # stale on purpose
        vulnerabilities=()),
}

STALE_SCAN_DAYS = 14


@dataclass
class VulnerabilityStore:
    postures: dict[str, AssetPosture] = field(default_factory=lambda: dict(CATALOGUE))

    def posture(self, asset: str) -> AssetPosture | None:
        return self.postures.get(asset)

    def context_for(self, alert: Alert) -> dict[str, Any]:
        """What an analyst would otherwise open a second tab to find."""
        posture = self.posture(alert.asset)
        if posture is None:
            return {"asset": alert.asset, "known": False,
                    "note": "asset not in the vulnerability inventory — coverage gap"}
        worst = posture.worst()
        return {
            "asset": posture.asset,
            "known": True,
            "internet_facing": posture.internet_facing,
            "crown_jewel": posture.crown_jewel,
            "last_scanned": posture.last_scanned,
            "open_vulnerabilities": len(posture.vulnerabilities),
            "worst": None if worst is None else {
                "cve": worst.cve, "package": worst.package, "cvss": worst.cvss,
                "known_exploited": worst.known_exploited,
                "fix": worst.fixed_version or "no fix published",
                "description": worst.description,
            },
        }

    def exposure_score(self, asset: str) -> float:
        """0.0–1.0. Feeds triage as a signal; see triage.sig_asset_exposure."""
        posture = self.posture(asset)
        if posture is None or not posture.vulnerabilities:
            return 0.0
        worst = posture.worst()
        score = 0.0
        if worst.known_exploited:
            score += 0.55
        elif worst.exploit_public:
            score += 0.3
        score += min(0.25, worst.cvss / 40.0)
        if posture.internet_facing:
            score += 0.15
        if posture.crown_jewel:
            score += 0.05
        return round(min(1.0, score), 4)

    def exposure_report(self, assets: Iterable[str] | None = None) -> list[dict[str, Any]]:
        """Assets ordered by what an attacker could do today."""
        names = list(assets) if assets is not None else list(self.postures)
        rows = []
        for name in names:
            posture = self.posture(name)
            if posture is None:
                continue
            worst = posture.worst()
            rows.append({
                "asset": name,
                "exposure": self.exposure_score(name),
                "open_vulnerabilities": len(posture.vulnerabilities),
                "worst_cve": worst.cve if worst else None,
                "known_exploited": bool(worst and worst.known_exploited),
                "internet_facing": posture.internet_facing,
                "patch_available": bool(worst and worst.patchable),
            })
        return sorted(rows, key=lambda r: r["exposure"], reverse=True)


STORE = VulnerabilityStore()
