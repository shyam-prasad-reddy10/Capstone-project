import subprocess

from core.scanner import classify_failure, run_trivy_scan, scan_from_report_file
from models.schemas import (
    ERR_IMAGE_PULL_FAILED, ERR_INVALID_IMAGE_REFERENCE, ERR_INVALID_REPORT, ERR_NETWORK, ERR_SCANNER,
    ERR_TIMEOUT, ERR_TRIVY_NOT_FOUND, SCAN_FAILED, SCAN_SUCCESS,
)
from tests.helpers import FIXTURES, FakeRunner, fixture_text


def test_successful_scan_records_evidence_and_safe_command():
    runner = FakeRunner(report_text=fixture_text("vulnerable_image"))
    result = run_trivy_scan("nginx:1.25", runner=runner, timeout_seconds=60)
    assert result.status == SCAN_SUCCESS and result.succeeded
    assert result.trivy_version == "0.99.0-test"
    assert result.db_updated_at.startswith("2026-01-15")
    assert result.raw_report["SchemaVersion"] == 2
    assert result.duration_seconds is not None and result.exit_code == 0
    assert result.scan_timestamp and result.config["scanners"] == "vuln"
    cmd, kwargs = runner.calls[-1]
    assert isinstance(cmd, list) and all(isinstance(part, str) for part in cmd)
    assert cmd[:2] == ["trivy", "image"] and cmd[-1] == "nginx:1.25"
    assert "json" in cmd and "vuln" in cmd
    assert not kwargs.get("shell")
    assert kwargs["capture_output"] is True and kwargs["timeout"] >= 60


def test_zero_vulnerabilities_is_success_not_failure():
    result = run_trivy_scan("alpine:3.19", runner=FakeRunner(report_text=fixture_text("clean_image")))
    assert result.status == SCAN_SUCCESS and result.error_code is None


def test_trivy_not_found():
    runner = FakeRunner(raise_on_version=FileNotFoundError("trivy"))
    result = run_trivy_scan("nginx:1.25", runner=runner)
    assert result.status == SCAN_FAILED and result.error_code == ERR_TRIVY_NOT_FOUND
    assert len(runner.calls) == 1  # never attempted a scan


def test_scanner_timeout():
    runner = FakeRunner(raise_on_scan=subprocess.TimeoutExpired(cmd=["trivy"], timeout=5, stderr=b"partial"))
    result = run_trivy_scan("nginx:1.25", runner=runner, timeout_seconds=5)
    assert result.status == SCAN_FAILED and result.error_code == ERR_TIMEOUT
    assert result.raw_report is None and "5 seconds" in result.error_message


def test_image_pull_failure():
    stderr = 'FATAL unable to find the specified image "nope:1" ... MANIFEST_UNKNOWN: manifest unknown'
    result = run_trivy_scan("nope:1", runner=FakeRunner(returncode=1, stderr=stderr))
    assert result.status == SCAN_FAILED and result.error_code == ERR_IMAGE_PULL_FAILED
    assert result.exit_code == 1 and "MANIFEST_UNKNOWN" in result.stderr


def test_network_error():
    stderr = "dial tcp: lookup index.docker.io: no such host"
    result = run_trivy_scan("nginx:1.25", runner=FakeRunner(returncode=1, stderr=stderr))
    assert result.error_code == ERR_NETWORK


def test_nonzero_exit_is_failure_even_if_a_report_exists():
    runner = FakeRunner(report_text=fixture_text("clean_image"), returncode=2, stderr="something odd")
    result = run_trivy_scan("nginx:1.25", runner=runner)
    assert result.status == SCAN_FAILED and result.error_code == ERR_SCANNER and result.exit_code == 2
    assert result.raw_report is None


def test_malformed_json_is_failure():
    result = run_trivy_scan("nginx:1.25", runner=FakeRunner(report_text=fixture_text("malformed_report")))
    assert result.status == SCAN_FAILED and result.error_code == ERR_INVALID_REPORT


def test_missing_empty_and_wrong_shape_reports_are_failures():
    for text in (None, "", "[]", '{"unrelated": true}'):
        result = run_trivy_scan("nginx:1.25", runner=FakeRunner(report_text=text))
        assert result.status == SCAN_FAILED and result.error_code == ERR_INVALID_REPORT, text


def test_invalid_reference_never_spawns_a_process():
    runner = FakeRunner()
    result = run_trivy_scan("nginx; rm -rf /", runner=runner)
    assert result.error_code == ERR_INVALID_IMAGE_REFERENCE and runner.calls == []


def test_classify_failure_defaults_to_scanner_error():
    assert classify_failure("") == ERR_SCANNER
    assert classify_failure("context deadline exceeded") == ERR_TIMEOUT


def test_fixture_loader_flags_fixture_and_fails_on_malformed():
    ok = scan_from_report_file(FIXTURES / "vulnerable_image.json")
    assert ok.succeeded and ok.is_fixture and "not executed" in ok.trivy_version
    bad = scan_from_report_file(FIXTURES / "malformed_report.json")
    assert bad.status == SCAN_FAILED and bad.is_fixture
