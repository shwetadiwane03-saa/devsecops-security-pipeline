
import streamlit as st
import pandas as pd
import json
import os

st.set_page_config(
    page_title="DevSecOps SOC Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ DevSecOps Security Operations Center")
st.caption("Major Project | DevSecOps CI/CD Security Pipeline")

# Report paths
REPORTS = {
    "Secret Scanning": "reports/secret_scan.json",
    "Gitleaks Scanning": "reports/gitleaks_scan.json",
    "SAST Scanning": "reports/sast_scan.json",
    "SCA Scanning": "reports/sca_scan.json",
    "Trivy Container Scanning": "reports/trivy_scan.json"
    "Semgrep SAST Scanning": "reports/semgrep_scan.json",
}


# Load JSON reports
def load_report(path):
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as file:
                return json.load(file)
        except Exception:
            return None
    return None


# Extract findings
def extract_findings(data):
    findings = []
# Semgrep findings
if isinstance(obj, dict) and "results" in obj:
    for item in obj["results"]:
        findings.append({
            "scanner": "Semgrep",
            "rule_id": item.get("check_id"),
            "file": item.get("path"),
            "line": item.get("start", {}).get("line"),
            "severity": item.get("extra", {}).get(
                "severity", "UNKNOWN"
            )
        })
    return
    def scan(obj):
        if isinstance(obj, list):
            for item in obj:
                scan(item)

        elif isinstance(obj, dict):
            # Trivy vulnerabilities
            if "VulnerabilityID" in obj:
                findings.append(obj)
                return

            # Gitleaks findings
            if "RuleID" in obj and "File" in obj:
                findings.append({
                    "scanner": "Gitleaks",
                    "rule_id": obj.get("RuleID"),
                    "file": obj.get("File"),
                    "line": obj.get("StartLine"),
                    "severity": "HIGH"
                })
                return

            # pip-audit findings
            if "id" in obj and (
                "fix_versions" in obj or "aliases" in obj
            ):
                findings.append(obj)
                return

            # Generic SAST / secret findings
            if "severity" in obj and any(
                key in obj for key in [
                    "file", "filename", "rule_id",
                    "type", "description", "message"
                ]
            ):
                findings.append(obj)
                return

            for value in obj.values():
                scan(value)

    scan(data)
    return findings


# Load reports
reports = {
    name: load_report(path)
    for name, path in REPORTS.items()
}

# Extract findings
results = {
    name: extract_findings(data) if data is not None else []
    for name, data in reports.items()
}


# Security Overview
st.header("📊 Security Overview")

col1, col2, col3, col4, col5 = st.columns(5)

total_findings = sum(len(items) for items in results.values())

col1.metric("Total Findings", total_findings)
col2.metric("Secret Findings", len(results["Secret Scanning"]))
col3.metric("Gitleaks Findings", len(results["Gitleaks Scanning"]))
col4.metric("SAST Findings", len(results["SAST Scanning"]))
col5.metric("Container Findings", len(results["Trivy Container Scanning"]))

st.divider()


# Scanner Status
st.subheader("🔍 Scanner Status")

status_cols = st.columns(5)

for col, (name, path) in zip(status_cols, REPORTS.items()):
    if reports[name] is not None:
        col.success(f"{name}\n\nCompleted")
    else:
        col.warning(f"{name}\n\nPending")

st.divider()


# Severity Distribution
st.subheader("⚠️ Severity Distribution")

severity_counts = {
    "CRITICAL": 0,
    "HIGH": 0,
    "MEDIUM": 0,
    "LOW": 0,
    "UNKNOWN": 0
}

for items in results.values():
    for item in items:
        severity = str(
            item.get("Severity", item.get("severity", "UNKNOWN"))
        ).upper()

        if severity in severity_counts:
            severity_counts[severity] += 1
        else:
            severity_counts["UNKNOWN"] += 1

severity_df = pd.DataFrame(
    list(severity_counts.items()),
    columns=["Severity", "Count"]
)

st.bar_chart(severity_df, x="Severity", y="Count")

st.divider()


# Detailed Security Reports
st.header("🛡️ Detailed Security Reports")

for name, path in REPORTS.items():

    with st.expander(f"📁 {name}", expanded=False):

        data = reports[name]
        findings = results[name]

        if data is None:
            st.warning("Report not found. Run this scanner first.")
            continue

        st.success(f"Report loaded: {path}")
        st.metric("Detected Findings", len(findings))

        if findings:
            df = pd.json_normalize(findings)
            st.dataframe(df, use_container_width=True)

            st.download_button(
                label=f"Download {name} Findings",
                data=json.dumps(findings, indent=4),
                file_name=name.lower().replace(" ", "_") + ".json",
                mime="application/json"
            )
        else:
            st.info("No findings extracted by the dashboard.")

        with st.expander("View Raw JSON"):
            st.json(data)

st.divider()

st.caption(
    "DevSecOps CI/CD Security Pipeline | "
    "SAST | SCA | Gitleaks | Secret Scanning | Trivy"
)

