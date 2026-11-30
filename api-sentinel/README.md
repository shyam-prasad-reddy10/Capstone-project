# API Sentinel

Container image vulnerability scanning with explainable, evidence-based remediation guidance.
Scans an image with **Trivy**, normalizes the findings, ranks them deterministically, and produces
remediation recommendations that stay traceable to scanner evidence. Nothing is auto-fixed, rebuilt or published.

**Status:** Phases 1-4 (scanner, parser, remediation engine, dashboard) are implemented.
Phase 5 (SQLite scan history) and Phase 6 (scan comparison) are **not implemented yet**; `storage/database.py` is a placeholder.

## Requirements
- Python 3.11+
- [Trivy CLI](https://trivy.dev/latest/getting-started/installation/) on your `PATH` (only for live scans; the offline demo does not need it)
- Network access for live scans (image pull + Trivy vulnerability database download)

## Install
```bash
cd api-sentinel
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
trivy --version                    # confirm Trivy is installed (live scans only)
```

## Run
```bash
streamlit run app.py
```
Enter an image such as `nginx:1.25`, `python:3.11-slim` or `node:20-alpine` and press **Scan Image**.
No scan starts until you press the button. The first scan may take longer while Trivy downloads its database.

## Test
```bash
pytest
```
Tests use a mocked subprocess runner and saved fixtures; they need no internet and no Trivy.

## Offline demonstration (fixtures)
In the app, open **Offline demonstration** and choose a fixture:

| File | Meaning |
|---|---|
| `tests/fixtures/vulnerable_image.json` | Simulated report: OS + Python + npm findings, multi-vulnerability packages, missing fix, missing severity |
| `tests/fixtures/clean_image.json` | Simulated successful scan with zero vulnerabilities |
| `tests/fixtures/malformed_report.json` | Deliberately truncated JSON; the app shows a **failed** scan, not a clean one |

**All fixture data is simulated.** IDs are `CVE-0000-*`, advisory URLs use `example.invalid`, and the app
and exports label fixture results as FIXTURE DATA.

## Live demonstration checklist
1. `streamlit run app.py` 2. enter a public image 3. Scan Image 4. review summary and ranked table
5. open recommendations and their evidence/advisory links 6. download JSON or CSV.
Do not assume any tag has a particular vulnerability count; results depend on the Trivy database at scan time.

## How it works
```
Streamlit UI -> image_validator -> scanner (Trivy via subprocess, argv list, no shell)
  -> trivy_parser -> prioritizer -> remediation -> report_generator / dashboard
```
`core/pipeline.py` is thin glue that calls parser -> prioritizer -> remediation so the scanner stays independent of processing.

- **Scan success** = Trivy exit 0 **and** a structurally valid report. Failures (missing Trivy, timeout, pull failure,
  network error, bad exit status, malformed/empty JSON) are reported as failed scans, never as clean ones.
- **Ranking** (see `core/prioritizer.py`): severity, then fix reported, then higher CVSS, then alphabetical tie-breaks.
  There is no numeric risk score and no claim about exploitability or business impact.
- **Recommendations** group findings by package + installed version. Fix status is `FIX_AVAILABLE`, `NO_FIX_REPORTED`
  or `MANUAL_INVESTIGATION_REQUIRED` (some but not all findings have a fix). A single candidate version is named only when
  Trivy reported exactly one fixed version for every finding of that package. Versions are never compared or invented.
- **Verification** is always `NOT_VERIFIED`. A fix reported by Trivy is not a verified remediation; verification needs
  a rescan of a rebuilt image (planned for Phase 6).
- OS packages also get a "investigate a maintained base-image update" note, without naming any tag.

## Reports
JSON (full scan metadata, summary, ranked findings, recommendations with evidence, warnings; optional raw Trivy report)
and CSV (one row per finding, including recommended action). CSV cells starting with `= + - @` are prefixed with `'`
to prevent spreadsheet formula injection.

## Test status
The suite was executed in the development sandbox with a minimal stand-in runner because `pytest` could not be installed there
(no network): 89 test cases passed. Run `pytest` on your machine to confirm with the real runner.
Trivy was **not available** in the sandbox, so the live Trivy path has only been exercised through mocks. Streamlit was also
unavailable; `app.py` was only smoke-run against a stub, so please start it once with real Streamlit.

## Known limitations
- Public registry images only; no private-registry authentication.
- Failure classification parses Trivy's stderr text and may fall back to `SCANNER_ERROR` for unfamiliar messages.
- Fixed-version strings are shown as Trivy reports them; multi-branch values (e.g. `1.2.6, 0.2.4`) are not resolved.
- Trivy's default image sources are used (local daemon first, then registry).
- Vulnerability-only scan (`--scanners vuln`); no secrets, misconfiguration or license scanning.

## Remaining work
Phase 5 SQLite history (`scans`, `vulnerabilities`, `recommendations`), Phase 6 before/after comparison with
`VERIFIED_BY_RESCAN` / `VERIFICATION_FAILED`, and the associated tests (scan-history persistence is test item 20 and is not covered yet).
