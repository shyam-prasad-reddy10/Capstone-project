"""Summaries and JSON/CSV exports (FR-06 sections B, C, E).

Pure functions over already-parsed data. CSV cells that start with a spreadsheet
formula character are prefixed with ``'`` because descriptions come from
untrusted advisory data.
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

from core.prioritizer import RANKING_RULES
from core.remediation import recommendation_key
from models.schemas import (
    FIX_AVAILABLE,
    NO_FIX_REPORTED,
    SEVERITIES,
    Recommendation,
    ScanResult,
    Vulnerability,
)

REPORT_FORMAT = "api-sentinel-report/1"
CSV_COLUMNS = [
    "priority_rank", "package_name", "installed_version", "vulnerability_id", "severity", "cvss_score",
    "fixed_version", "fix_availability", "package_type", "component_type", "target", "advisory_url",
    "status", "data_source", "recommended_action", "verification_status",
]
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def build_summary(vulnerabilities: list[Vulnerability]) -> dict[str, int]:
    counts = {sev.lower(): 0 for sev in SEVERITIES}
    for v in vulnerabilities:
        key = v.severity.lower() if v.severity in SEVERITIES else "unknown"
        counts[key] += 1
    with_fix = sum(1 for v in vulnerabilities if v.fix_available)
    return {"total": len(vulnerabilities), **counts,
            "with_fix": with_fix, "without_fix": len(vulnerabilities) - with_fix}


def vulnerability_rows(vulns: Iterable[Vulnerability]) -> list[dict[str, Any]]:
    """Rows for the dashboard table (section C)."""
    return [{
        "Rank": v.priority_rank,
        "Package": v.package_name,
        "Installed version": v.installed_version,
        "Vulnerability ID": v.vulnerability_id,
        "Severity": v.severity,
        "CVSS": v.cvss_score,
        "Fixed version": v.fixed_version,
        "Package type": v.package_type,
        "Advisory": v.advisory_url,
    } for v in vulns]


def findings_to_csv(vulns: list[Vulnerability], recs: list[Recommendation]) -> str:
    """One CSV row per finding, with the grouped recommendation's action and verification status."""
    by_key = {(r.package_name, r.installed_version, r.component_type): r for r in recs}
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for v in vulns:
        rec = by_key.get(recommendation_key(v))
        writer.writerow([_safe(x) for x in (
            v.priority_rank, v.package_name, v.installed_version, v.vulnerability_id, v.severity, v.cvss_score,
            v.fixed_version, FIX_AVAILABLE if v.fix_available else NO_FIX_REPORTED, v.package_type,
            v.component_type, v.target, v.advisory_url, v.status, v.data_source,
            rec.recommended_action if rec else "", rec.verification_status if rec else "",
        )])
    return buffer.getvalue()


def build_report(scan: ScanResult, vulns: list[Vulnerability], recs: list[Recommendation],
                 warnings: Optional[list[str]] = None, include_raw: bool = False) -> dict[str, Any]:
    scan_info = {k: v for k, v in asdict(scan).items() if k != "raw_report"}
    report: dict[str, Any] = {
        "report_format": REPORT_FORMAT,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "data_origin": ("FIXTURE: simulated/saved report, no scan was executed" if scan.is_fixture
                        else "Live Trivy scan"),
        "notice": ("Scanner evidence and application-generated advice are kept separate. Fixed versions are "
                   "reported by Trivy and are not verified. Results depend on the Trivy version and "
                   "vulnerability database at scan time."),
        "scan": scan_info,
        "summary": build_summary(vulns) if scan.succeeded else None,
        "ranking_rules": RANKING_RULES,
        "vulnerabilities": [v.to_dict() for v in vulns],
        "recommendations": [r.to_dict() for r in recs],
        "warnings": list(warnings or []),
    }
    if include_raw:
        report["raw_trivy_report"] = scan.raw_report
    return report


def report_to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False)


def report_filename(scan: ScanResult, extension: str, suffix: str = "") -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", scan.image_reference).strip("-")[:60] or "image"
    stamp = re.sub(r"[^0-9]", "", scan.scan_timestamp)[:14] or "scan"
    prefix = "fixture-" if scan.is_fixture else ""
    return f"api-sentinel-{prefix}{slug}-{stamp}{suffix}.{extension}"


def _safe(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text
