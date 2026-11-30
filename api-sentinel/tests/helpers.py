"""Shared test helpers: a fake subprocess runner and fixture paths. No network, no Trivy needed."""
import subprocess
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"
VERSION_TEXT = "Version: 0.99.0-test\nVulnerability DB:\n  Version: 2\n  UpdatedAt: 2026-01-15 00:00:00 +0000 UTC\n"


class FakeRunner:
    """Stands in for subprocess.run. Records calls and can write a report to the --output path."""

    def __init__(self, report_text=None, returncode=0, stderr="", raise_on_version=None, raise_on_scan=None):
        self.report_text, self.returncode, self.stderr = report_text, returncode, stderr
        self.raise_on_version, self.raise_on_scan = raise_on_version, raise_on_scan
        self.calls = []

    def __call__(self, cmd, **kwargs):
        self.calls.append((list(cmd), kwargs))
        if "--version" in cmd:
            if self.raise_on_version:
                raise self.raise_on_version
            return subprocess.CompletedProcess(cmd, 0, stdout=VERSION_TEXT, stderr="")
        if self.raise_on_scan:
            raise self.raise_on_scan
        if self.report_text is not None:
            Path(cmd[cmd.index("--output") + 1]).write_text(self.report_text, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, self.returncode, stdout="", stderr=self.stderr)


def fixture_text(name):
    return (FIXTURES / f"{name}.json").read_text(encoding="utf-8")
