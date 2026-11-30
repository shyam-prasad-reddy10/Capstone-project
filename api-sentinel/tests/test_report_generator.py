import csv
import io
import json

from core.pipeline import analyze_scan
from core.report_generator import (
    CSV_COLUMNS, build_report, build_summary, findings_to_csv, report_filename, report_to_json,
)
from core.scanner import scan_from_report_file
from models.schemas import SCAN_FAILED, ScanResult, Vulnerability
from tests.helpers import FIXTURES


def analysis(name="vulnerable_image"):
    return analyze_scan(scan_from_report_file(FIXTURES / f"{name}.json"))


def test_summary_counts():
    s = analysis().summary
    assert s == {"total": 12, "critical": 2, "high": 4, "medium": 3, "low": 2, "unknown": 1,
                 "with_fix": 9, "without_fix": 3}


def test_clean_scan_summary_is_all_zero():
    assert analysis("clean_image").summary["total"] == 0


def test_json_report_is_labelled_complete_and_roundtrips():
    a = analysis()
    data = json.loads(report_to_json(build_report(a.scan, a.vulnerabilities, a.recommendations, a.warnings)))
    assert data["data_origin"].startswith("FIXTURE") and data["scan"]["is_fixture"] is True
    assert data["scan"]["image_digest"].startswith("sha256:") and "raw_report" not in data["scan"]
    assert len(data["vulnerabilities"]) == 12 and len(data["recommendations"]) == 9
    assert data["recommendations"][0]["verification_status"] == "NOT_VERIFIED"
    assert data["recommendations"][0]["evidence"] and data["ranking_rules"] and "raw_trivy_report" not in data


def test_raw_report_is_optional_for_auditing():
    a = analysis()
    data = build_report(a.scan, a.vulnerabilities, a.recommendations, include_raw=True)
    assert data["raw_trivy_report"]["SchemaVersion"] == 2


def test_csv_has_one_row_per_finding_with_recommendation_columns():
    a = analysis()
    rows = list(csv.DictReader(io.StringIO(findings_to_csv(a.vulnerabilities, a.recommendations))))
    assert list(rows[0].keys()) == CSV_COLUMNS and len(rows) == 12
    top = rows[0]
    assert top["vulnerability_id"] == "CVE-0000-10001" and top["priority_rank"] == "1"
    assert top["fix_availability"] == "FIX_AVAILABLE" and top["verification_status"] == "NOT_VERIFIED"
    nofix = next(r for r in rows if r["vulnerability_id"] == "CVE-0000-10004")
    assert nofix["fix_availability"] == "NO_FIX_REPORTED" and "Manual investigation required" in nofix["recommended_action"]


def test_csv_neutralizes_spreadsheet_formulas():
    v = Vulnerability(vulnerability_id="=HYPERLINK(\"x\")", package_name="@evil", installed_version="1")
    text = findings_to_csv([v], [])
    assert "'=HYPERLINK" in text and "'@evil" in text


def test_failed_scan_report_says_failed_and_has_no_summary():
    scan = ScanResult(image_reference="nope:1", status=SCAN_FAILED, error_code="IMAGE_PULL_FAILED",
                      error_message="boom", scan_timestamp="2026-01-01T00:00:00+00:00")
    data = build_report(scan, [], [])
    assert data["scan"]["status"] == "FAILED" and data["summary"] is None


def test_filename_is_filesystem_safe_and_marks_fixtures():
    a = analysis()
    name = report_filename(a.scan, "json")
    assert name.startswith("api-sentinel-fixture-") and name.endswith(".json") and "/" not in name
    assert build_summary([])["total"] == 0
