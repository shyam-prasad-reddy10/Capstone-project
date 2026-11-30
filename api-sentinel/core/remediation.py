"""Evidence-based remediation recommendations (FR-05).

Each recommendation covers one package + installed version (+ component type)
and is built only from scanner fields. Rules:

* R-OS-FIX / R-APP-FIX / R-UNKNOWN-FIX : every finding for the package has a reported fix
* R-NO-FIX                             : no finding has a reported fix
* R-PARTIAL-FIX                        : some findings have a fix, some do not

The engine never invents versions or base-image tags, never compares version
strings (ordering rules differ per ecosystem), and never marks anything
verified. Verification needs a rescan of a rebuilt image (not part of this module).
"""
from __future__ import annotations

from collections import OrderedDict
from typing import Iterable, Optional

from core.prioritizer import prioritize
from models.schemas import (
    COMPONENT_APPLICATION,
    COMPONENT_OS,
    FIX_AVAILABLE,
    MANUAL_INVESTIGATION_REQUIRED,
    NO_FIX_REPORTED,
    NOT_VERIFIED,
    Evidence,
    Recommendation,
    Vulnerability,
)

NO_FIX_ACTION = "No fixed version identified. Manual investigation required."
_NO_FIX_STATUSES = {"will_not_fix", "end_of_life", "fix_deferred", "unfixed"}

_BASE_IMAGE_HINT = (
    "This is an OS package, so it may come from the base image: also investigate whether a "
    "maintained update of the base image already includes the fix. No replacement base-image tag is suggested."
)


def recommendation_key(vuln: Vulnerability) -> tuple:
    """Findings sharing this key are grouped into one recommendation."""
    return (vuln.package_name, vuln.installed_version, vuln.component_type)


def generate_recommendations(vulnerabilities: Iterable[Vulnerability],
                             image_reference: Optional[str] = None) -> list[Recommendation]:
    """Group findings by package + installed version and build one recommendation per group.

    Output order follows the best-ranked finding in each group.
    """
    groups: "OrderedDict[tuple, list[Vulnerability]]" = OrderedDict()
    for vuln in prioritize(vulnerabilities):
        groups.setdefault(recommendation_key(vuln), []).append(vuln)
    return [_build(group) for group in groups.values()]


def _build(group: list[Vulnerability]) -> Recommendation:
    first = group[0]
    pkg, installed, component = first.package_name, first.installed_version, first.component_type
    installed_text = installed or "unknown version"

    fixed_sets: "OrderedDict[str, set[str]]" = OrderedDict()
    for v in group:
        fixed_sets.setdefault(v.vulnerability_id, set())
        if v.fixed_version:
            fixed_sets[v.vulnerability_id].add(v.fixed_version)
    fixed_map = {vid: (" | ".join(sorted(s)) if s else None) for vid, s in fixed_sets.items()}
    ids = list(fixed_map)
    fixed_ids = [i for i in ids if fixed_map[i]]
    unfixed_ids = [i for i in ids if not fixed_map[i]]
    distinct_fixed = {fixed_map[i] for i in fixed_ids}

    if not unfixed_ids:
        status = FIX_AVAILABLE
    elif not fixed_ids:
        status = NO_FIX_REPORTED
    else:
        status = MANUAL_INVESTIGATION_REQUIRED
    # A single candidate is named only when it is the one version Trivy reported for every finding.
    candidate = next(iter(distinct_fixed)) if status == FIX_AVAILABLE and len(distinct_fixed) == 1 else None

    rule_id, action = _action(status, component, pkg, installed_text, candidate, fixed_ids, unfixed_ids)
    targets = sorted({v.target for v in group if v.target})
    ptypes = sorted({v.package_type for v in group if v.package_type})
    refs: list[str] = []
    for v in group:
        if v.advisory_url and v.advisory_url not in refs:
            refs.append(v.advisory_url)

    return Recommendation(
        package_name=pkg,
        installed_version=installed,
        component_type=component,
        package_type=", ".join(ptypes) or None,
        targets=targets,
        vulnerability_ids=ids,
        highest_severity=first.severity,  # group is already in priority order
        fixed_versions_by_vulnerability=fixed_map,
        candidate_fixed_version=candidate,
        fix_availability_status=status,
        recommended_action=action,
        explanation=_explanation(group, ids, fixed_map, installed_text, targets, rule_id, status, candidate),
        rule_id=rule_id,
        advisory_references=refs,
        evidence=[_evidence(v) for v in group],
        verification_status=NOT_VERIFIED,
        limitations=_limitations(group, status, distinct_fixed, unfixed_ids),
        potential_base_image=component == COMPONENT_OS,
    )


def _action(status: str, component: str, pkg: str, installed: str, candidate: Optional[str],
            fixed_ids: list[str], unfixed_ids: list[str]) -> tuple[str, str]:
    if status == NO_FIX_REPORTED:
        return "R-NO-FIX", NO_FIX_ACTION
    target_text = (f"to {candidate} (the fixed version reported by Trivy)" if candidate
                   else "to a version that includes every fix shown in the evidence (Trivy reports different fixed versions per vulnerability)")
    if status == MANUAL_INVESTIGATION_REQUIRED:
        return "R-PARTIAL-FIX", (
            f"Manual investigation required. Trivy reports fixes for {len(fixed_ids)} of "
            f"{len(fixed_ids) + len(unfixed_ids)} vulnerabilities in '{pkg}' {installed}; no fixed version "
            f"was identified for: {', '.join(unfixed_ids)}. Updating for the fixable ones may not resolve the rest."
        )
    if component == COMPONENT_OS:
        return "R-OS-FIX", (
            f"Update OS package '{pkg}' from {installed} {target_text} by rebuilding the image so the package "
            f"is upgraded, then rescan. {_BASE_IMAGE_HINT}"
        )
    if component == COMPONENT_APPLICATION:
        return "R-APP-FIX", (
            f"Update application dependency '{pkg}' from {installed} {target_text} in the project's dependency "
            "manifest or lockfile, rebuild the image, then rescan."
        )
    return "R-UNKNOWN-FIX", (
        f"Determine how '{pkg}' {installed} was installed (OS package, application dependency or bundled binary) "
        f"before choosing an update path; Trivy reports fixes for it. Update {target_text}, rebuild and rescan."
    )


def _explanation(group: list[Vulnerability], ids: list[str], fixed_map: dict, installed: str,
                 targets: list[str], rule_id: str, status: str, candidate: Optional[str]) -> str:
    pkg = group[0].package_name
    count = len(ids)
    scanner = (
        f"Scanner evidence: Trivy reported {count} vulnerabilit{'y' if count == 1 else 'ies'} "
        f"({', '.join(ids)}) affecting {pkg} {installed}"
        + (f" in {', '.join(targets)}" if targets else "") + ". "
    )
    shown = [f"{vid}: {fixed if fixed else 'no fixed version reported'}" for vid, fixed in fixed_map.items()]
    scanner += "Fixed versions reported: " + "; ".join(shown) + ". "
    flagged = sorted({v.status for v in group if v.status in _NO_FIX_STATUSES})
    if flagged:
        scanner += f"Advisory status values include: {', '.join(flagged)}. "
    advice = (f"Application-generated advice: rule {rule_id} applied because fix availability for this package is {status}"
              + (f" and exactly one fixed version ({candidate}) was reported for all findings" if candidate else "")
              + ". This is generated guidance, not scanner output.")
    return scanner + advice


def _limitations(group: list[Vulnerability], status: str, distinct_fixed: set, unfixed_ids: list[str]) -> list[str]:
    notes = [
        "A fixed version reported by Trivy is not a verified remediation. Rebuild the image and rescan to verify.",
        "Severity and CVSS are scanner data; they do not show exploitability or business impact in your environment.",
        "Results depend on the Trivy version and vulnerability database at scan time and can change after updates.",
    ]
    if len(distinct_fixed) > 1:
        notes.append("Fixed versions differ between vulnerabilities; this tool does not compare version strings, "
                     "so no single version is claimed to resolve all of them.")
    if any("," in f for f in distinct_fixed):
        notes.append("Trivy lists several fixed versions (often different release branches); pick the one matching your branch.")
    if unfixed_ids and status == MANUAL_INVESTIGATION_REQUIRED:
        notes.append("Vulnerabilities without a reported fix may need a different package, a mitigation, or a vendor response.")
    return notes


def _evidence(v: Vulnerability) -> Evidence:
    return Evidence(
        vulnerability_id=v.vulnerability_id, severity=v.severity, installed_version=v.installed_version,
        fixed_version=v.fixed_version, status=v.status, cvss_score=v.cvss_score, target=v.target,
        data_source=v.data_source, advisory_url=v.advisory_url, references=list(v.references),
    )
