"""Shared data models and constants.

Plain dataclasses and string constants only. This module contains no scanning,
parsing, ranking or remediation logic so that every other module can import it
without creating dependencies between them.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional

# --- Severity ---------------------------------------------------------------
# Order matters: index in this tuple is the severity rank (0 = most severe).
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")

# --- Component classification ----------------------------------------------
COMPONENT_OS = "OS"
COMPONENT_APPLICATION = "APPLICATION"
COMPONENT_UNKNOWN = "UNKNOWN"

# --- Fix availability (FR-05) ----------------------------------------------
FIX_AVAILABLE = "FIX_AVAILABLE"
NO_FIX_REPORTED = "NO_FIX_REPORTED"
MANUAL_INVESTIGATION_REQUIRED = "MANUAL_INVESTIGATION_REQUIRED"

# --- Verification (FR-05) ---------------------------------------------------
NOT_VERIFIED = "NOT_VERIFIED"
VERIFIED_BY_RESCAN = "VERIFIED_BY_RESCAN"
VERIFICATION_FAILED = "VERIFICATION_FAILED"

# --- Scan status and error codes -------------------------------------------
SCAN_SUCCESS = "SUCCESS"
SCAN_FAILED = "FAILED"

ERR_INVALID_IMAGE_REFERENCE = "INVALID_IMAGE_REFERENCE"
ERR_TRIVY_NOT_FOUND = "TRIVY_NOT_FOUND"
ERR_TIMEOUT = "TIMEOUT"
ERR_IMAGE_PULL_FAILED = "IMAGE_PULL_FAILED"
ERR_NETWORK = "NETWORK_ERROR"
ERR_SCANNER = "SCANNER_ERROR"
ERR_INVALID_REPORT = "INVALID_REPORT"


@dataclass
class Vulnerability:
    """One normalized finding. Missing scanner values stay ``None``."""

    vulnerability_id: str
    package_name: str
    installed_version: Optional[str] = None
    fixed_version: Optional[str] = None  # exactly as reported by Trivy
    severity: str = "UNKNOWN"
    cvss_score: Optional[float] = None
    cvss_source: Optional[str] = None  # which advisory source/version the score came from
    description: Optional[str] = None
    title: Optional[str] = None
    target: str = ""
    package_type: Optional[str] = None  # Trivy "Type", e.g. debian, npm, python-pkg
    component_type: str = COMPONENT_UNKNOWN
    advisory_url: Optional[str] = None
    references: list[str] = field(default_factory=list)
    status: Optional[str] = None  # Trivy "Status", e.g. fixed, affected, will_not_fix
    data_source: Optional[str] = None  # advisory database that supplied the entry
    severity_source: Optional[str] = None
    package_path: Optional[str] = None
    priority_rank: Optional[int] = None  # position in the deterministic ordering

    @property
    def fix_available(self) -> bool:
        return bool(self.fixed_version)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["fix_available"] = self.fix_available
        return data


@dataclass
class Evidence:
    """Scanner-reported facts that back a recommendation (not app-generated advice)."""

    vulnerability_id: str
    severity: str
    installed_version: Optional[str]
    fixed_version: Optional[str]
    status: Optional[str]
    cvss_score: Optional[float]
    target: str
    data_source: Optional[str]
    advisory_url: Optional[str]
    references: list[str] = field(default_factory=list)


@dataclass
class Recommendation:
    """Application-generated remediation advice for one package + installed version."""

    package_name: str
    installed_version: Optional[str]
    component_type: str
    package_type: Optional[str]
    targets: list[str]
    vulnerability_ids: list[str]
    highest_severity: str
    fixed_versions_by_vulnerability: dict[str, Optional[str]]
    candidate_fixed_version: Optional[str]
    fix_availability_status: str
    recommended_action: str
    explanation: str
    rule_id: str
    advisory_references: list[str]
    evidence: list[Evidence]
    verification_status: str = NOT_VERIFIED
    limitations: list[str] = field(default_factory=list)
    potential_base_image: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    """Outcome of one scan attempt. ``status`` is the only success indicator."""

    image_reference: str
    status: str
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    image_digest: Optional[str] = None
    os_info: Optional[str] = None
    trivy_version: Optional[str] = None
    db_updated_at: Optional[str] = None
    scan_timestamp: str = ""
    duration_seconds: Optional[float] = None
    exit_code: Optional[int] = None
    stderr: str = ""
    config: dict[str, Any] = field(default_factory=dict)
    raw_report: Optional[dict[str, Any]] = None
    is_fixture: bool = False
    source_file: Optional[str] = None

    @property
    def succeeded(self) -> bool:
        return self.status == SCAN_SUCCESS
