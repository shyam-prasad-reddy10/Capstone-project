"""Deterministic ordering of findings (FR-04).

There is deliberately NO numeric risk score. Findings are ordered by a fixed
sequence of comparisons; ``priority_rank`` is just the position in that order.
Severity is the scanner's label and is not a statement about exploitability or
business impact.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Iterable

from models.schemas import SEVERITIES, Vulnerability

RANKING_RULES = (
    "Findings are ordered by these rules, applied in sequence:\n"
    "1. Severity: CRITICAL, HIGH, MEDIUM, LOW, then UNKNOWN (scanner-reported label).\n"
    "2. Within the same severity, findings with a fixed version reported by Trivy come first.\n"
    "3. Then higher CVSS score first; findings with no CVSS score come after scored ones.\n"
    "4. Remaining ties are broken alphabetically by vulnerability ID, package, version and target "
    "so the order is always reproducible.\n"
    "The rank is a position in this list, not a risk score. Severity does not measure "
    "exploitability or business impact in your environment."
)

_SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}


def severity_rank(severity: str) -> int:
    return _SEVERITY_RANK.get(severity, _SEVERITY_RANK["UNKNOWN"])


def priority_key(vuln: Vulnerability) -> tuple:
    score = vuln.cvss_score
    cvss_part = (0, -score) if score is not None else (1, 0.0)
    return (
        severity_rank(vuln.severity),
        0 if vuln.fix_available else 1,
        cvss_part,
        vuln.vulnerability_id,
        vuln.package_name,
        vuln.installed_version or "",
        vuln.target,
    )


def prioritize(vulnerabilities: Iterable[Vulnerability]) -> list[Vulnerability]:
    """Return copies sorted by the ranking rules, with ``priority_rank`` set (1 = first)."""
    ordered = sorted(vulnerabilities, key=priority_key)
    return [replace(v, priority_rank=position) for position, v in enumerate(ordered, start=1)]
