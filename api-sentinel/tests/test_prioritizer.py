import json

from core.prioritizer import RANKING_RULES, prioritize
from core.trivy_parser import parse_report
from models.schemas import Vulnerability
from tests.helpers import fixture_text


def v(vid, sev, fixed=None, cvss=None):
    return Vulnerability(vulnerability_id=vid, package_name="p", installed_version="1", severity=sev,
                         fixed_version=fixed, cvss_score=cvss)


def test_severity_is_primary():
    ranked = prioritize([v("L", "LOW", "2", 9.9), v("U", "UNKNOWN", "2"), v("C", "CRITICAL"), v("M", "MEDIUM", "2")])
    assert [x.vulnerability_id for x in ranked] == ["C", "M", "L", "U"]


def test_fix_beats_no_fix_within_same_severity_even_with_lower_cvss():
    ranked = prioritize([v("nofix", "HIGH", None, 9.0), v("fix", "HIGH", "2", 5.0)])
    assert [x.vulnerability_id for x in ranked] == ["fix", "nofix"]


def test_higher_cvss_first_and_missing_cvss_last():
    ranked = prioritize([v("none", "HIGH", "2"), v("low", "HIGH", "2", 5.0), v("high", "HIGH", "2", 8.0)])
    assert [x.vulnerability_id for x in ranked] == ["high", "low", "none"]


def test_ties_are_deterministic_and_ranks_are_positions():
    items = [v("B", "LOW", "2", 3.0), v("A", "LOW", "2", 3.0)]
    assert [x.vulnerability_id for x in prioritize(items)] == ["A", "B"]
    assert [x.vulnerability_id for x in prioritize(list(reversed(items)))] == ["A", "B"]
    assert [x.priority_rank for x in prioritize(items)] == [1, 2]


def test_input_is_not_mutated():
    original = v("A", "LOW")
    prioritize([original])
    assert original.priority_rank is None


def test_fixture_ranking_order():
    ranked = prioritize(parse_report(json.loads(fixture_text("vulnerable_image"))).vulnerabilities)
    assert [x.vulnerability_id.replace("CVE-0000-", "") for x in ranked] == [
        "10001", "30001", "20001", "20003", "10002", "10005", "10003", "20002", "10007", "30002", "10004", "10006"]


def test_rules_are_documented_and_make_no_exploitability_claim():
    assert "not a risk score" in RANKING_RULES and "exploitability" in RANKING_RULES
