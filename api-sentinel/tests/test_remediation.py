import json

from core.remediation import NO_FIX_ACTION, generate_recommendations
from core.trivy_parser import parse_report
from models.schemas import (
    COMPONENT_APPLICATION, COMPONENT_OS, FIX_AVAILABLE, MANUAL_INVESTIGATION_REQUIRED, NO_FIX_REPORTED,
    NOT_VERIFIED, Vulnerability,
)
from tests.helpers import fixture_text


def recs_by_pkg():
    vulns = parse_report(json.loads(fixture_text("vulnerable_image"))).vulnerabilities
    return {r.package_name: r for r in generate_recommendations(vulns, "fixture/demo-app:1.0-simulated")}


def test_one_recommendation_per_package_version():
    assert len(recs_by_pkg()) == 9


def test_case1_os_package_with_fix():
    r = recs_by_pkg()["zlib1g"]
    assert r.fix_availability_status == FIX_AVAILABLE and r.candidate_fixed_version == "1:1.2.13-1+deb12u1"
    assert r.component_type == COMPONENT_OS and r.rule_id == "R-OS-FIX"
    assert "rebuilding the image" in r.recommended_action


def test_case2_application_dependency_with_fix():
    r = recs_by_pkg()["requests"]
    assert r.component_type == COMPONENT_APPLICATION and r.candidate_fixed_version == "2.20.0"
    assert "dependency" in r.recommended_action and "rebuild" in r.recommended_action


def test_case3_no_fix_reported():
    r = recs_by_pkg()["libc6"]
    assert r.fix_availability_status == NO_FIX_REPORTED and r.candidate_fixed_version is None
    assert r.recommended_action == "No fixed version identified. Manual investigation required." == NO_FIX_ACTION
    assert "will_not_fix" in r.explanation


def test_case4_multiple_vulns_one_package_does_not_assume_first_fix_resolves_all():
    r = recs_by_pkg()["libssl3"]
    assert r.vulnerability_ids == ["CVE-0000-10001", "CVE-0000-10002"]
    assert r.fixed_versions_by_vulnerability == {"CVE-0000-10001": "3.0.13-1", "CVE-0000-10002": "3.0.14-1"}
    assert r.candidate_fixed_version is None
    assert any("no single version is claimed" in note for note in r.limitations)


def test_case4_partial_fix_requires_manual_investigation():
    r = recs_by_pkg()["libexpat1"]
    assert r.fix_availability_status == MANUAL_INVESTIGATION_REQUIRED and r.candidate_fixed_version is None
    assert "CVE-0000-10007" in r.recommended_action and "Manual investigation required" in r.recommended_action


def test_case5_os_package_mentions_base_image_without_inventing_a_tag():
    r = recs_by_pkg()["zlib1g"]
    assert r.potential_base_image and "base image" in r.recommended_action
    assert ":" not in r.recommended_action.split("base image")[-1].split(".")[0]  # no invented tag
    assert recs_by_pkg()["requests"].potential_base_image is False


def test_every_recommendation_is_traceable_and_unverified():
    for r in recs_by_pkg().values():
        assert r.verification_status == NOT_VERIFIED
        assert r.vulnerability_ids and len(r.evidence) >= len(r.vulnerability_ids)
        assert {e.vulnerability_id for e in r.evidence} == set(r.vulnerability_ids)
        assert r.explanation.startswith("Scanner evidence:") and "Application-generated advice:" in r.explanation
        assert any("not a verified remediation" in n for n in r.limitations)


def test_evidence_preserves_scanner_fields_and_advisories():
    r = recs_by_pkg()["libssl3"]
    e = next(x for x in r.evidence if x.vulnerability_id == "CVE-0000-10001")
    assert (e.severity, e.installed_version, e.fixed_version, e.status) == ("CRITICAL", "3.0.11-1", "3.0.13-1", "fixed")
    assert e.advisory_url == "https://example.invalid/advisories/CVE-0000-10001" and len(e.references) == 2
    assert r.advisory_references == [
        "https://example.invalid/advisories/CVE-0000-10001", "https://example.invalid/advisories/CVE-0000-10002"]


def test_multiple_branch_fixed_value_is_passed_through_with_warning():
    r = recs_by_pkg()["minimist"]
    assert r.candidate_fixed_version == "1.2.6, 0.2.4"
    assert any("release branches" in n for n in r.limitations)


def test_recommendations_follow_priority_order():
    pkgs = list(recs_by_pkg())
    assert pkgs[:3] == ["libssl3", "lodash", "requests"] and pkgs[-1] == "tar"


def test_no_findings_means_no_recommendations():
    assert generate_recommendations([]) == []


def test_missing_installed_version_is_handled():
    r = generate_recommendations([Vulnerability(vulnerability_id="X-1", package_name="pkg", severity="HIGH")])[0]
    assert r.installed_version is None and r.fix_availability_status == NO_FIX_REPORTED
