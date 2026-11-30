from core.pipeline import FIX_FILTER_FIX, FIX_FILTER_NO_FIX, analyze_scan, filter_vulnerabilities
from core.scanner import scan_from_report_file
from models.schemas import SCAN_FAILED, SCAN_SUCCESS, ScanResult
from tests.helpers import FIXTURES


def vulnerable():
    return analyze_scan(scan_from_report_file(FIXTURES / "vulnerable_image.json"))


def test_end_to_end_from_fixture():
    a = vulnerable()
    assert a.scan.status == SCAN_SUCCESS and a.scan.os_info == "debian 12.5" and a.scan.image_digest
    assert a.vulnerabilities[0].priority_rank == 1 and len(a.recommendations) == 9


def test_failed_scan_yields_no_findings_and_no_summary():
    a = analyze_scan(scan_from_report_file(FIXTURES / "malformed_report.json"))
    assert a.scan.status == SCAN_FAILED and a.vulnerabilities == [] and a.summary is None


def test_unparseable_report_downgrades_a_scan_to_failed():
    scan = ScanResult(image_reference="x", status=SCAN_SUCCESS, raw_report={"Results": "bad"})
    a = analyze_scan(scan)
    assert a.scan.status == SCAN_FAILED and a.scan.error_code == "INVALID_REPORT"


def test_filters():
    vulns = vulnerable().vulnerabilities
    assert len(filter_vulnerabilities(vulns)) == 12
    assert {v.severity for v in filter_vulnerabilities(vulns, severities=["CRITICAL"])} == {"CRITICAL"}
    assert len(filter_vulnerabilities(vulns, fix_filter=FIX_FILTER_FIX)) == 9
    assert len(filter_vulnerabilities(vulns, fix_filter=FIX_FILTER_NO_FIX)) == 3
    assert {v.package_type for v in filter_vulnerabilities(vulns, package_types=["npm"])} == {"npm"}
    assert filter_vulnerabilities(vulns, severities=[]) == []
