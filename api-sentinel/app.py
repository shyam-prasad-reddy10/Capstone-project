"""API Sentinel -- Streamlit dashboard (Phases 1-4).

Run with:  streamlit run app.py

Nothing is scanned until the user presses "Scan Image".
"""
from __future__ import annotations

from pathlib import Path

import pandas as pd
import streamlit as st

from core.pipeline import (
    FIX_FILTER_ALL,
    FIX_FILTER_FIX,
    FIX_FILTER_NO_FIX,
    Analysis,
    analyze_scan,
    filter_vulnerabilities,
)
from core.prioritizer import RANKING_RULES
from core.report_generator import (
    build_report,
    findings_to_csv,
    report_filename,
    report_to_json,
    vulnerability_rows,
)
from core.scanner import DEFAULT_TIMEOUT_SECONDS, run_trivy_scan, scan_from_report_file
from models.schemas import SEVERITIES

FIXTURE_DIR = Path(__file__).parent / "tests" / "fixtures"


def main() -> None:
    st.set_page_config(page_title="API Sentinel", layout="wide")
    st.title("API Sentinel")
    st.caption("Container image vulnerability scanning with evidence-based remediation guidance (Trivy).")

    render_scan_section()
    analysis: Analysis | None = st.session_state.get("analysis")
    if analysis is None:
        st.info("Enter an image reference and press Scan Image, or load an offline fixture.")
        return
    scan = analysis.scan
    if not scan.succeeded:
        st.error(f"Scan failed ({scan.error_code}): {scan.error_message}")
        st.warning("This is a failed scan, not a clean result. No vulnerability data is shown.")
        if scan.stderr:
            with st.expander("Scanner error output"):
                st.code(scan.stderr)
        return
    if scan.is_fixture:
        st.warning("FIXTURE DATA: this is a saved/simulated report, not a live scan of a real image.")

    render_summary(analysis)
    filtered = render_table(analysis)
    render_recommendations(analysis, filtered)
    render_reports(analysis)
    st.divider()
    st.subheader("F. Scan History")
    st.caption("Not implemented yet (Phase 5).")


def render_scan_section() -> None:
    st.header("A. Image Scan")
    image = st.text_input("Container image reference", placeholder="nginx:1.25", key="image_ref")
    timeout = st.number_input("Scan timeout (seconds)", min_value=30, max_value=1800,
                              value=DEFAULT_TIMEOUT_SECONDS, step=30)
    if st.button("Scan Image", type="primary"):
        with st.spinner("Scanning with Trivy. The first scan may download the vulnerability database..."):
            st.session_state["analysis"] = analyze_scan(run_trivy_scan(image, timeout_seconds=int(timeout)))

    fixtures = sorted(p.name for p in FIXTURE_DIR.glob("*.json")) if FIXTURE_DIR.is_dir() else []
    if fixtures:
        with st.expander("Offline demonstration (saved fixture reports, no Trivy or network needed)"):
            choice = st.selectbox("Fixture report", fixtures)
            if st.button("Load fixture report"):
                st.session_state["analysis"] = analyze_scan(scan_from_report_file(FIXTURE_DIR / choice))

    analysis: Analysis | None = st.session_state.get("analysis")
    if analysis is not None:
        scan = analysis.scan
        status_cols = st.columns(3)
        status_cols[0].metric("Scan status", scan.status)
        status_cols[1].metric("Duration", f"{scan.duration_seconds:.1f} s" if scan.duration_seconds is not None else "n/a")
        status_cols[2].metric("Scanner version", scan.trivy_version or "unknown")


def render_summary(analysis: Analysis) -> None:
    scan, summary = analysis.scan, analysis.summary
    st.header("B. Vulnerability Summary")
    st.write(f"**Image:** {scan.image_reference}  |  **Digest:** {scan.image_digest or 'not available'}  |  "
             f"**Scanned:** {scan.scan_timestamp}")
    if scan.db_updated_at:
        st.caption(f"Vulnerability database updated: {scan.db_updated_at}. Results can change when the database updates.")
    rows = [("Total", summary["total"]), ("Critical", summary["critical"]), ("High", summary["high"]),
            ("Medium", summary["medium"]), ("Low", summary["low"]), ("Unknown", summary["unknown"]),
            ("With reported fix", summary["with_fix"]), ("Without reported fix", summary["without_fix"])]
    for chunk in (rows[:4], rows[4:]):
        cols = st.columns(len(chunk))
        for col, (label, value) in zip(cols, chunk):
            col.metric(label, value)
    if summary["total"] == 0:
        st.success("The scan completed successfully and Trivy reported no known vulnerabilities in the scanned targets.")
    if analysis.warnings:
        with st.expander(f"Parser warnings ({len(analysis.warnings)})"):
            for warning in analysis.warnings:
                st.write(f"- {warning}")


def render_table(analysis: Analysis):
    st.header("C. Vulnerabilities")
    vulns = analysis.vulnerabilities
    with st.expander("How findings are ranked"):
        st.text(RANKING_RULES)
    type_options = sorted({v.package_type or "unknown" for v in vulns})
    col1, col2, col3 = st.columns(3)
    severities = col1.multiselect("Severity", list(SEVERITIES), default=list(SEVERITIES))
    fix_filter = col2.selectbox("Fix availability", [FIX_FILTER_ALL, FIX_FILTER_FIX, FIX_FILTER_NO_FIX])
    package_types = col3.multiselect("Package type", type_options, default=type_options)
    filtered = filter_vulnerabilities(vulns, severities, fix_filter, package_types)
    st.caption(f"Showing {len(filtered)} of {len(vulns)} findings.")
    if filtered:
        st.dataframe(pd.DataFrame(vulnerability_rows(filtered)), use_container_width=True, hide_index=True,
                     column_config={"Advisory": st.column_config.LinkColumn("Advisory")})
    return filtered


def render_recommendations(analysis: Analysis, filtered) -> None:
    st.header("D. Remediation Recommendations")
    st.caption("Scanner evidence and application-generated advice are labelled separately. "
               "A reported fix is not a verified remediation.")
    visible_ids = {v.vulnerability_id for v in filtered}
    recs = [r for r in analysis.recommendations if visible_ids.intersection(r.vulnerability_ids)]
    if not recs:
        st.write("No recommendations for the current filter.")
    for rec in recs:
        label = (f"[{rec.highest_severity}] {rec.package_name} {rec.installed_version or '(version unknown)'}"
                 f" - {rec.fix_availability_status}")
        with st.expander(label):
            st.write(f"**Affected package:** {rec.package_name} ({rec.component_type.lower()}, "
                     f"{rec.package_type or 'type unknown'})")
            st.write(f"**Current version:** {rec.installed_version or 'unknown'}")
            st.write(f"**Candidate fixed version:** {rec.candidate_fixed_version or 'none identified as a single version'}")
            st.write(f"**Recommended action:** {rec.recommended_action}")
            st.write(f"**Explanation:** {rec.explanation}")
            st.write(f"**Verification status:** {rec.verification_status}")
            st.write("**Supporting evidence (from Trivy):**")
            st.dataframe(pd.DataFrame([{
                "Vulnerability": e.vulnerability_id, "Severity": e.severity, "CVSS": e.cvss_score,
                "Installed": e.installed_version, "Fixed": e.fixed_version, "Status": e.status,
                "Target": e.target, "Data source": e.data_source, "Advisory": e.advisory_url,
            } for e in rec.evidence]), use_container_width=True, hide_index=True,
                column_config={"Advisory": st.column_config.LinkColumn("Advisory")})
            st.write("**Limitations:**")
            for note in rec.limitations:
                st.write(f"- {note}")


def render_reports(analysis: Analysis) -> None:
    st.header("E. Reports")
    scan = analysis.scan
    report = build_report(scan, analysis.vulnerabilities, analysis.recommendations, analysis.warnings)
    col1, col2, col3 = st.columns(3)
    col1.download_button("Download JSON Report", report_to_json(report),
                         file_name=report_filename(scan, "json"), mime="application/json")
    col2.download_button("Download CSV Report", findings_to_csv(analysis.vulnerabilities, analysis.recommendations),
                         file_name=report_filename(scan, "csv"), mime="text/csv")
    raw = build_report(scan, analysis.vulnerabilities, analysis.recommendations, analysis.warnings, include_raw=True)
    col3.download_button("Download JSON with raw Trivy report", report_to_json(raw),
                         file_name=report_filename(scan, "json", "-with-raw"), mime="application/json")


main()
