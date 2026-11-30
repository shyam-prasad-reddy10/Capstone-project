"""Trivy scan orchestration (FR-01, FR-02).

Responsibility: run Trivy safely and return a ``ScanResult``. This module does
NOT interpret vulnerabilities; it only decides whether the scan itself
succeeded and keeps the raw report for the parser.

Safety rules enforced here:
* the command is an argv list; ``shell=True`` is never used
* the image reference is validated first and passed as one argv element
* output goes to a private temporary directory that is always removed
* a scan is SUCCESS only if Trivy exited 0 AND produced a structurally valid
  report. Vulnerability counts are never used to decide success.
"""
from __future__ import annotations

import json
import re
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from core.image_validator import ImageReferenceError, validate_image_reference
from models.schemas import (
    ERR_IMAGE_PULL_FAILED,
    ERR_INVALID_IMAGE_REFERENCE,
    ERR_INVALID_REPORT,
    ERR_NETWORK,
    ERR_SCANNER,
    ERR_TIMEOUT,
    ERR_TRIVY_NOT_FOUND,
    SCAN_FAILED,
    SCAN_SUCCESS,
    ScanResult,
)

DEFAULT_TIMEOUT_SECONDS = 180
_VERSION_TIMEOUT_SECONDS = 30
_TIMEOUT_GRACE_SECONDS = 15  # lets Trivy report its own timeout before we kill it
_STDERR_TAIL_CHARS = 4000

# Order of checks matters; see classify_failure().
_PULL_PATTERNS = (
    "manifest unknown", "manifest_unknown", "name_unknown", "name unknown",
    "pull access denied", "repository does not exist", "unauthorized", "denied:",
)
_TIMEOUT_PATTERNS = ("context deadline exceeded", "timed out", "timeout exceeded")
_NETWORK_PATTERNS = (
    "no such host", "dial tcp", "i/o timeout", "connection refused", "connection reset",
    "network is unreachable", "tls handshake", "temporary failure in name resolution",
    "failed to download", "unexpected eof",
)
_WEAK_PULL_PATTERNS = ("unable to find the specified image", "not found", "no such image")

Runner = Callable[..., "subprocess.CompletedProcess[str]"]


def classify_failure(stderr: str) -> str:
    """Map Trivy's stderr to an error code (best effort; unknown -> SCANNER_ERROR)."""
    text = (stderr or "").lower()
    if any(p in text for p in _PULL_PATTERNS):
        return ERR_IMAGE_PULL_FAILED
    if any(p in text for p in _TIMEOUT_PATTERNS):
        return ERR_TIMEOUT
    if any(p in text for p in _NETWORK_PATTERNS):
        return ERR_NETWORK
    if any(p in text for p in _WEAK_PULL_PATTERNS):
        return ERR_IMAGE_PULL_FAILED
    return ERR_SCANNER


def run_trivy_scan(
    image_reference: str,
    *,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    trivy_executable: str = "trivy",
    runner: Runner = subprocess.run,
) -> ScanResult:
    """Scan one image with Trivy and return a structured result (never raises for scan problems)."""
    timestamp = _utc_now()
    config: dict[str, Any] = {
        "scanners": "vuln",
        "format": "json",
        "timeout_seconds": timeout_seconds,
        "trivy_executable": trivy_executable,
    }

    try:
        image = validate_image_reference(image_reference)
    except ImageReferenceError as exc:
        return _failed(str(image_reference), ERR_INVALID_IMAGE_REFERENCE, str(exc), timestamp, config)

    version, db_updated_at, missing = _read_trivy_version(runner, trivy_executable)
    if missing:
        return _failed(
            image, ERR_TRIVY_NOT_FOUND,
            f"Trivy executable '{trivy_executable}' was not found. Install Trivy and make sure it is on PATH.",
            timestamp, config,
        )

    with tempfile.TemporaryDirectory(prefix="api-sentinel-") as tmp_dir:
        report_path = Path(tmp_dir) / "trivy-report.json"
        command = [
            trivy_executable, "image",
            "--scanners", "vuln",
            "--format", "json",
            "--output", str(report_path),
            "--no-progress",
            "--timeout", f"{timeout_seconds}s",
            image,
        ]
        config["command"] = [c if c != str(report_path) else "<temp report file>" for c in command]
        started = time.monotonic()
        try:
            proc = runner(
                command,
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=timeout_seconds + _TIMEOUT_GRACE_SECONDS,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            return _failed(
                image, ERR_TIMEOUT,
                f"Trivy did not finish within {timeout_seconds} seconds. "
                "Try again, use a smaller image, or increase the timeout.",
                timestamp, config, trivy_version=version, db_updated_at=db_updated_at,
                duration=time.monotonic() - started, stderr=_as_text(exc.stderr),
            )
        except FileNotFoundError:
            return _failed(image, ERR_TRIVY_NOT_FOUND, f"Trivy executable '{trivy_executable}' was not found.",
                           timestamp, config)
        except OSError as exc:
            return _failed(image, ERR_SCANNER, f"Could not start Trivy: {exc}", timestamp, config,
                           trivy_version=version, db_updated_at=db_updated_at)
        duration = time.monotonic() - started
        stderr = _tail(proc.stderr)

        if proc.returncode != 0:
            code = classify_failure(proc.stderr)
            return _failed(
                image, code, _failure_message(code, proc.returncode), timestamp, config,
                trivy_version=version, db_updated_at=db_updated_at, duration=duration,
                exit_code=proc.returncode, stderr=stderr,
            )

        report, problem = _load_report(report_path)

    if report is None:
        return _failed(
            image, ERR_INVALID_REPORT, f"Trivy exited successfully but its report is unusable: {problem}",
            timestamp, config, trivy_version=version, db_updated_at=db_updated_at,
            duration=duration, exit_code=proc.returncode, stderr=stderr,
        )

    return ScanResult(
        image_reference=image, status=SCAN_SUCCESS, trivy_version=version, db_updated_at=db_updated_at,
        scan_timestamp=timestamp, duration_seconds=round(duration, 3), exit_code=proc.returncode,
        stderr=stderr, config=config, raw_report=report,
    )


def scan_from_report_file(path: str | Path) -> ScanResult:
    """Load a saved Trivy JSON report (offline demo). The result is always flagged ``is_fixture``.

    Nothing is executed: no Trivy run, no network. Version fields say so explicitly.
    """
    path = Path(path)
    timestamp = _utc_now()
    config = {"source": "saved report file", "file": path.name}
    report, problem = _load_report(path)
    if report is None:
        return ScanResult(
            image_reference=path.stem, status=SCAN_FAILED, error_code=ERR_INVALID_REPORT,
            error_message=f"Saved report is unusable: {problem}", scan_timestamp=timestamp,
            config=config, is_fixture=True, source_file=str(path),
        )
    created = report.get("CreatedAt")
    return ScanResult(
        image_reference=str(report.get("ArtifactName") or path.stem), status=SCAN_SUCCESS,
        trivy_version="not executed (saved report)", scan_timestamp=created if isinstance(created, str) else timestamp,
        config=config, raw_report=report, is_fixture=True, source_file=str(path),
    )


# --- helpers ----------------------------------------------------------------

def _read_trivy_version(runner: Runner, executable: str) -> tuple[Optional[str], Optional[str], bool]:
    """Return (version, vulnerability DB UpdatedAt, trivy_missing)."""
    try:
        proc = runner(
            [executable, "--version"], capture_output=True, text=True, stdin=subprocess.DEVNULL,
            timeout=_VERSION_TIMEOUT_SECONDS, check=False, shell=False,
        )
    except FileNotFoundError:
        return None, None, True
    except (OSError, subprocess.TimeoutExpired):
        return None, None, False  # version is nice-to-have; the scan itself will report real problems
    if proc.returncode != 0:
        return None, None, False
    text = proc.stdout or ""
    version = re.search(r"^Version:\s*(\S+)", text, re.MULTILINE)
    db_updated = re.search(r"UpdatedAt:\s*(.+)", text)
    return (version.group(1) if version else None, db_updated.group(1).strip() if db_updated else None, False)


def _load_report(path: Path) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """Return (report, None) or (None, problem). Success requires a structurally valid report."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None, "no report file was written"
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"report could not be read ({exc})"
    if not text.strip():
        return None, "report file is empty"
    try:
        report = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, f"invalid or truncated JSON ({exc})"
    if not isinstance(report, dict):
        return None, "report root is not a JSON object"
    if "SchemaVersion" not in report and "ArtifactName" not in report:
        return None, "report has neither SchemaVersion nor ArtifactName, so it does not look like a Trivy report"
    if "Results" in report and report["Results"] is not None and not isinstance(report["Results"], list):
        return None, "'Results' is not a list"
    return report, None


def _failure_message(code: str, exit_code: int) -> str:
    messages = {
        ERR_IMAGE_PULL_FAILED: "Trivy could not pull the image. Check the image name and tag, and that it is a public image.",
        ERR_NETWORK: "A network error stopped the scan (registry or vulnerability database unreachable).",
        ERR_TIMEOUT: "Trivy reported that the scan timed out.",
        ERR_SCANNER: "Trivy failed.",
    }
    return f"{messages.get(code, 'Trivy failed.')} (exit status {exit_code})"


def _failed(image: str, code: str, message: str, timestamp: str, config: dict[str, Any], *,
            trivy_version: Optional[str] = None, db_updated_at: Optional[str] = None,
            duration: Optional[float] = None, exit_code: Optional[int] = None, stderr: str = "") -> ScanResult:
    return ScanResult(
        image_reference=image, status=SCAN_FAILED, error_code=code, error_message=message,
        trivy_version=trivy_version, db_updated_at=db_updated_at, scan_timestamp=timestamp,
        duration_seconds=round(duration, 3) if duration is not None else None, exit_code=exit_code,
        stderr=_tail(stderr), config=config,
    )


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def _tail(text: Any) -> str:
    return _as_text(text)[-_STDERR_TAIL_CHARS:]


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()
