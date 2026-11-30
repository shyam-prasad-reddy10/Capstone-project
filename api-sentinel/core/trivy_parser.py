"""Trivy JSON report -> normalized ``Vulnerability`` objects (FR-03).

Responsibility: parsing and normalization only. No ranking, no advice.
Missing values stay ``None``; nothing is invented. One malformed entry is
skipped with a warning instead of failing the whole report.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from models.schemas import (
    COMPONENT_APPLICATION,
    COMPONENT_OS,
    COMPONENT_UNKNOWN,
    SEVERITIES,
    Vulnerability,
)

# Trivy result "Type" values, used only when "Class" is absent or unrecognized.
_OS_TYPES = {
    "alpine", "debian", "ubuntu", "redhat", "centos", "rocky", "alma", "amazon", "oracle", "suse",
    "opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles", "photon", "fedora", "wolfi",
    "chainguard", "cbl-mariner", "azurelinux", "echo", "minimos",
}
_APP_TYPES = {
    "pip", "pipenv", "poetry", "uv", "python-pkg", "npm", "yarn", "pnpm", "node-pkg", "bun", "jar", "pom",
    "gradle", "sbt", "gomod", "gobinary", "cargo", "rust-binary", "bundler", "gemspec", "composer",
    "composer-vendor", "nuget", "dotnet-core", "conan", "cocoapods", "swift", "pub", "mix", "hex",
    "conda-pkg", "conda-environment",
}


class ReportParseError(ValueError):
    """The report as a whole cannot be interpreted as a Trivy report."""


@dataclass
class ParseOutput:
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def classify_component(result_class: Optional[str], result_type: Optional[str]) -> str:
    """OS package vs application dependency, from Trivy's own Class/Type labels."""
    if result_class == "os-pkgs":
        return COMPONENT_OS
    if result_class == "lang-pkgs":
        return COMPONENT_APPLICATION
    kind = (result_type or "").lower()
    if kind in _OS_TYPES:
        return COMPONENT_OS
    if kind in _APP_TYPES:
        return COMPONENT_APPLICATION
    return COMPONENT_UNKNOWN


def parse_report(report: Any) -> ParseOutput:
    """Parse a decoded Trivy JSON report. A report with no findings returns an empty list."""
    if not isinstance(report, dict):
        raise ReportParseError("Trivy report root must be a JSON object.")
    results = report.get("Results")
    out = ParseOutput()
    if results is None:
        return out  # Trivy omits Results entirely when it has nothing to report
    if not isinstance(results, list):
        raise ReportParseError("'Results' must be a list.")

    for index, result in enumerate(results):
        if not isinstance(result, dict):
            out.warnings.append(f"Results[{index}] is not an object and was skipped.")
            continue
        target = _clean(result.get("Target")) or f"(unnamed target {index})"
        component = classify_component(_clean(result.get("Class")), _clean(result.get("Type")))
        package_type = _clean(result.get("Type"))
        raw_vulns = result.get("Vulnerabilities")
        if raw_vulns is None:
            continue
        if not isinstance(raw_vulns, list):
            out.warnings.append(f"Vulnerabilities for target '{target}' is not a list and was skipped.")
            continue
        for raw in raw_vulns:
            try:
                vuln = _parse_vulnerability(raw, target, package_type, component, out.warnings)
            except (TypeError, ValueError, AttributeError) as exc:
                out.warnings.append(f"A finding in target '{target}' was skipped ({exc}).")
                continue
            if vuln is not None:
                out.vulnerabilities.append(vuln)
    return out


def extract_image_digest(report: dict[str, Any]) -> Optional[str]:
    """Manifest digest from Metadata.RepoDigests when present, else ``None`` (ImageID is not a manifest digest)."""
    metadata = report.get("Metadata")
    digests = metadata.get("RepoDigests") if isinstance(metadata, dict) else None
    if isinstance(digests, list):
        for entry in digests:
            if isinstance(entry, str) and "@" in entry:
                return entry.split("@", 1)[1]
    return None


def extract_os_info(report: dict[str, Any]) -> Optional[str]:
    metadata = report.get("Metadata")
    os_info = metadata.get("OS") if isinstance(metadata, dict) else None
    if isinstance(os_info, dict):
        parts = [_clean(os_info.get("Family")), _clean(os_info.get("Name"))]
        text = " ".join(p for p in parts if p)
        return text or None
    return None


# --- internals --------------------------------------------------------------

def _parse_vulnerability(raw: Any, target: str, package_type: Optional[str], component: str,
                         warnings: list[str]) -> Optional[Vulnerability]:
    if not isinstance(raw, dict):
        raise TypeError("finding is not an object")
    vuln_id = _clean(raw.get("VulnerabilityID"))
    package = _clean(raw.get("PkgName"))
    if not vuln_id or not package:
        warnings.append(f"A finding in target '{target}' lacks a vulnerability ID or package name and was skipped.")
        return None

    raw_severity = _clean(raw.get("Severity"))
    severity = (raw_severity or "").upper()
    if severity not in SEVERITIES:
        warnings.append(
            f"{vuln_id} ({package}): severity {'missing' if raw_severity is None else repr(raw_severity)}; classified UNKNOWN."
        )
        severity = "UNKNOWN"

    severity_source = _clean(raw.get("SeveritySource"))
    score, score_source = _extract_cvss(raw.get("CVSS"), severity_source)

    data_source = raw.get("DataSource")
    data_source_id = None
    if isinstance(data_source, dict):
        data_source_id = _clean(data_source.get("ID")) or _clean(data_source.get("Name"))

    references = [r.strip() for r in raw.get("References") or [] if isinstance(r, str) and r.strip()]
    primary = _clean(raw.get("PrimaryURL"))

    return Vulnerability(
        vulnerability_id=vuln_id,
        package_name=package,
        installed_version=_clean(raw.get("InstalledVersion")),
        fixed_version=_clean(raw.get("FixedVersion")),
        severity=severity,
        cvss_score=score,
        cvss_source=score_source,
        description=_clean(raw.get("Description")),
        title=_clean(raw.get("Title")),
        target=target,
        package_type=package_type,
        component_type=component,
        advisory_url=primary or (references[0] if references else None),
        references=references,
        status=_clean(raw.get("Status")),
        data_source=data_source_id,
        severity_source=severity_source,
        package_path=_clean(raw.get("PkgPath")),
    )


def _extract_cvss(cvss: Any, severity_source: Optional[str]) -> tuple[Optional[float], Optional[str]]:
    """Deterministic pick: V3 before V2; within a version try the severity source, then nvd, then others A-Z."""
    if not isinstance(cvss, dict):
        return None, None
    sources: list[str] = []
    for name in (severity_source, "nvd"):
        if name and name in cvss and name not in sources:
            sources.append(name)
    sources += sorted(k for k in cvss if k not in sources)
    for key, label in (("V3Score", "CVSS v3"), ("V2Score", "CVSS v2")):
        for source in sources:
            entry = cvss.get(source)
            if isinstance(entry, dict):
                score = _to_score(entry.get(key))
                if score is not None:
                    return score, f"{source} {label}"
    return None, None


def _to_score(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0.0 <= score <= 10.0 else None


def _clean(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = value.strip() if isinstance(value, str) else str(value).strip()
    return text or None
