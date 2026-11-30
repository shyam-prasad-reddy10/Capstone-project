"""Glue between the independent modules: parse -> prioritize -> recommend.

Kept separate from scanner.py so that scanning stays independent of
vulnerability processing. Contains no business rules of its own.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Optional

from core.prioritizer import prioritize
from core.remediation import generate_recommendations
from core.report_generator import build_summary
from core.trivy_parser import ReportParseError, extract_image_digest, extract_os_info, parse_report
from models.schemas import (
    ERR_INVALID_REPORT,
    SCAN_FAILED,
    Recommendation,
    ScanResult,
    Vulnerability,
)

FIX_FILTER_ALL = "All"
FIX_FILTER_FIX = "Fix reported"
FIX_FILTER_NO_FIX = "No fix reported"


@dataclass
class Analysis:
    scan: ScanResult
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    recommendations: list[Recommendation] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def summary(self) -> Optional[dict[str, int]]:
        return build_summary(self.vulnerabilities) if self.scan.succeeded else None


def analyze_scan(scan: ScanResult) -> Analysis:
    """Turn a ScanResult into prioritized findings and recommendations. Failed scans yield no findings."""
    if not scan.succeeded or scan.raw_report is None:
        return Analysis(scan=scan)
    try:
        parsed = parse_report(scan.raw_report)
    except ReportParseError as exc:
        failed = replace(scan, status=SCAN_FAILED, error_code=ERR_INVALID_REPORT,
                         error_message=f"The report could not be interpreted: {exc}")
        return Analysis(scan=failed)
    scan = replace(scan, image_digest=extract_image_digest(scan.raw_report),
                   os_info=extract_os_info(scan.raw_report))
    ranked = prioritize(parsed.vulnerabilities)
    return Analysis(scan=scan, vulnerabilities=ranked,
                    recommendations=generate_recommendations(ranked, scan.image_reference),
                    warnings=parsed.warnings)


def filter_vulnerabilities(vulns: list[Vulnerability], severities: Optional[list[str]] = None,
                           fix_filter: str = FIX_FILTER_ALL,
                           package_types: Optional[list[str]] = None) -> list[Vulnerability]:
    """Dashboard filters. ``None`` means "no restriction"; an empty list means "nothing selected"."""
    result = []
    for v in vulns:
        if severities is not None and v.severity not in severities:
            continue
        if fix_filter == FIX_FILTER_FIX and not v.fix_available:
            continue
        if fix_filter == FIX_FILTER_NO_FIX and v.fix_available:
            continue
        if package_types is not None and (v.package_type or "unknown") not in package_types:
            continue
        result.append(v)
    return result
