import json

import pytest

from core.trivy_parser import ReportParseError, classify_component, extract_image_digest, parse_report
from models.schemas import COMPONENT_APPLICATION, COMPONENT_OS, COMPONENT_UNKNOWN
from tests.helpers import fixture_text


def load(name):
    return json.loads(fixture_text(name))


def by_id(out, vid):
    return next(v for v in out.vulnerabilities if v.vulnerability_id == vid)


def test_parses_all_fields_of_a_finding():
    v = by_id(parse_report(load("vulnerable_image")), "CVE-0000-10001")
    assert (v.package_name, v.installed_version, v.fixed_version) == ("libssl3", "3.0.11-1", "3.0.13-1")
    assert v.severity == "CRITICAL" and v.cvss_score == 9.8 and v.cvss_source == "nvd CVSS v3"
    assert v.package_type == "debian" and v.target.startswith("fixture/demo-app")
    assert v.advisory_url == "https://example.invalid/advisories/CVE-0000-10001"
    assert v.status == "fixed" and v.data_source == "debian" and v.description


def test_total_count_and_multiple_vulns_per_package():
    out = parse_report(load("vulnerable_image"))
    assert len(out.vulnerabilities) == 12
    assert sorted(v.vulnerability_id for v in out.vulnerabilities if v.package_name == "libssl3") == [
        "CVE-0000-10001", "CVE-0000-10002"]


def test_os_package_classification():
    out = parse_report(load("vulnerable_image"))
    assert by_id(out, "CVE-0000-10003").component_type == COMPONENT_OS


def test_application_dependency_classification():
    out = parse_report(load("vulnerable_image"))
    assert by_id(out, "CVE-0000-20001").component_type == COMPONENT_APPLICATION
    assert by_id(out, "CVE-0000-30001").component_type == COMPONENT_APPLICATION


def test_classify_component_falls_back_to_type_then_unknown():
    assert classify_component(None, "alpine") == COMPONENT_OS
    assert classify_component(None, "npm") == COMPONENT_APPLICATION
    assert classify_component("weird", "mystery") == COMPONENT_UNKNOWN


def test_missing_severity_becomes_unknown_with_warning():
    out = parse_report(load("vulnerable_image"))
    assert by_id(out, "CVE-0000-10006").severity == "UNKNOWN"
    assert any("CVE-0000-10006" in w and "severity" in w for w in out.warnings)


def test_missing_fixed_version_stays_none():
    out = parse_report(load("vulnerable_image"))
    v = by_id(out, "CVE-0000-10004")
    assert v.fixed_version is None and not v.fix_available
    assert v.cvss_score == 3.3 and v.cvss_source == "nvd CVSS v2"
    assert by_id(out, "CVE-0000-10005").cvss_score is None  # no score is not invented


def test_clean_report_has_no_findings_and_no_warnings():
    out = parse_report(load("clean_image"))
    assert out.vulnerabilities == [] and out.warnings == []
    assert parse_report({"SchemaVersion": 2}).vulnerabilities == []  # Results omitted entirely


def test_image_digest_extraction():
    assert extract_image_digest(load("vulnerable_image")).startswith("sha256:0123")
    assert extract_image_digest(load("clean_image")) is None


@pytest.mark.parametrize("bad", [[], "text", {"Results": "nope"}])
def test_structurally_invalid_report_raises(bad):
    with pytest.raises(ReportParseError):
        parse_report(bad)


def test_malformed_entries_are_skipped_not_fatal():
    report = {"SchemaVersion": 2, "Results": [
        "junk",
        {"Target": "t", "Class": "os-pkgs", "Type": "debian", "Vulnerabilities": [
            {"PkgName": "no-id"}, "not-a-dict",
            {"VulnerabilityID": "CVE-0000-1", "PkgName": "ok", "InstalledVersion": "1", "Severity": "high"}]}]}
    out = parse_report(report)
    assert [v.vulnerability_id for v in out.vulnerabilities] == ["CVE-0000-1"]
    assert out.vulnerabilities[0].severity == "HIGH" and len(out.warnings) >= 3
