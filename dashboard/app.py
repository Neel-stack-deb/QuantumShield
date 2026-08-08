from __future__ import annotations

from html import escape
from pathlib import Path
import sys

import pandas as pd
import streamlit as st

# Allows `streamlit run dashboard/app.py` from the project root.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dashboard.data import (  # noqa: E402
    DashboardDataError,
    actions_of,
    confidence_of,
    finding_location,
    inventory_findings,
    load_json,
    migration_findings,
    metric_counts,
    priority_of,
    quantum_safe_of,
    rationale_of,
    readiness,
    risk_findings,
    role_of,
    safe_float,
    severity_of,
    target_of,
    top_risks,
)
from analysis_pipeline import run_analysis_pipeline  # noqa: E402
from github_source.actions_installer import (  # noqa: E402
    GitHubActionsInstallError,
    install_quantumshield_workflow,
)
from github_source.repository import (  # noqa: E402
    GitHubRepositoryError,
    clone_public_repository,
    is_github_repository_url,
)
from simulator.engine import SUPPORTED_TARGETS, simulate_from_report, simulate_migration  # noqa: E402

st.set_page_config(
    page_title="QuantumShield",
    page_icon="Q",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    :root {
        --qs-bg: #071017;
        --qs-surface: #0d1720;
        --qs-surface-2: #121d29;
        --qs-border: rgba(140, 165, 190, 0.18);
        --qs-text: #e6edf4;
        --qs-muted: #9eb0c2;
        --qs-cyan: #58d6ff;
        --qs-green: #5fd38c;
        --qs-amber: #f2c14e;
        --qs-red: #ff6b6b;
        --qs-blue: #7aa8ff;
    }
    .stApp {
        background:
            radial-gradient(circle at top left, rgba(88, 214, 255, 0.08), transparent 26%),
            radial-gradient(circle at top right, rgba(95, 211, 140, 0.05), transparent 22%),
            var(--qs-bg);
        color: var(--qs-text);
    }
    .block-container {padding-top: 1.2rem; padding-bottom: 2rem;}
    .hero {
        padding: 1.4rem 1.5rem;
        border: 1px solid var(--qs-border);
        border-radius: 18px;
        background: linear-gradient(180deg, rgba(18, 29, 41, 0.94), rgba(13, 23, 32, 0.98));
        box-shadow: 0 12px 30px rgba(0, 0, 0, 0.22);
        margin-bottom: 1rem;
    }
    .hero-eyebrow {
        letter-spacing: 0.18em;
        text-transform: uppercase;
        color: var(--qs-cyan);
        font-size: 0.72rem;
        font-weight: 700;
        margin-bottom: 0.3rem;
    }
    .hero h1 {
        margin: 0;
        color: var(--qs-text);
        font-size: 2.1rem;
        line-height: 1.06;
    }
    .hero p {
        margin: 0.55rem 0 0.85rem 0;
        color: var(--qs-muted);
        font-size: 1rem;
    }
    .hero-meta {
        display: flex;
        flex-wrap: wrap;
        gap: 0.45rem;
        align-items: center;
    }
    .chip {
        display: inline-flex;
        align-items: center;
        gap: 0.35rem;
        padding: 0.34rem 0.7rem;
        border: 1px solid var(--qs-border);
        border-radius: 999px;
        background: rgba(255, 255, 255, 0.02);
        color: var(--qs-text);
        font-size: 0.78rem;
        line-height: 1;
    }
    .chip.success {border-color: rgba(95, 211, 140, 0.35); color: #b6f1cb;}
    .chip.info {border-color: rgba(88, 214, 255, 0.35); color: #c9efff;}
    .chip.warn {border-color: rgba(242, 193, 78, 0.35); color: #ffe3a1;}
    .stage-row {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 0.7rem;
        margin: 1rem 0 1.1rem;
    }
    .stage-card, .stat-card, .summary-card, .recommendation-card, .detail-card {
        border: 1px solid var(--qs-border);
        border-radius: 16px;
        background: linear-gradient(180deg, rgba(18, 29, 41, 0.94), rgba(12, 21, 30, 0.98));
        box-shadow: 0 10px 24px rgba(0, 0, 0, 0.16);
    }
    .stage-card {
        padding: 0.75rem 0.9rem;
        min-height: 86px;
    }
    .stage-label, .section-label, .stat-label {
        color: var(--qs-cyan);
        text-transform: uppercase;
        letter-spacing: 0.14em;
        font-size: 0.68rem;
        font-weight: 700;
        margin-bottom: 0.3rem;
    }
    .stage-title, .section-h2, .recommendation-title {
        color: var(--qs-text);
        font-weight: 700;
    }
    .stage-title {
        font-size: 0.98rem;
        margin-bottom: 0.18rem;
    }
    .stage-body, .card-subtitle, .muted, .fine-print, .section-lead, .stat-note, .recommendation-subtitle {
        color: var(--qs-muted);
    }
    .section-label {
        margin-bottom: 0.25rem;
    }
    .section-h2 {
        font-size: 1.35rem;
        margin-bottom: 0.2rem;
    }
    .section-lead {
        margin-bottom: 0.8rem;
    }
    .stat-card, .summary-card {
        padding: 0.95rem 1rem;
        min-height: 118px;
    }
    .stat-card.accent, .summary-card.accent, .recommendation-card.accent {
        border-color: rgba(88, 214, 255, 0.38);
        box-shadow: 0 0 0 1px rgba(88, 214, 255, 0.08), 0 10px 24px rgba(0, 0, 0, 0.16);
    }
    .stat-label {
        color: var(--qs-muted);
        font-size: 0.78rem;
        margin-bottom: 0.35rem;
    }
    .stat-value {
        color: var(--qs-text);
        font-size: 1.95rem;
        line-height: 1;
        font-weight: 800;
        margin-bottom: 0.28rem;
    }
    .stat-value.small {font-size: 1.25rem;}
    .stat-note {
        font-size: 0.84rem;
        line-height: 1.3;
    }
    .progress-track {
        margin-top: 0.7rem;
        height: 8px;
        border-radius: 999px;
        background: rgba(255, 255, 255, 0.05);
        overflow: hidden;
        border: 1px solid rgba(255, 255, 255, 0.05);
    }
    .progress-fill {
        height: 100%;
        border-radius: inherit;
        background: linear-gradient(90deg, var(--qs-cyan), var(--qs-green));
    }
    .badge {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        padding: 0.28rem 0.6rem;
        border-radius: 999px;
        border: 1px solid var(--qs-border);
        font-size: 0.75rem;
        font-weight: 700;
        letter-spacing: 0.04em;
        line-height: 1;
        white-space: nowrap;
    }
    .badge.good {background: rgba(95, 211, 140, 0.08); color: #bbf5d2; border-color: rgba(95, 211, 140, 0.35);}
    .badge.warn {background: rgba(242, 193, 78, 0.08); color: #ffe5a7; border-color: rgba(242, 193, 78, 0.35);}
    .badge.danger {background: rgba(255, 107, 107, 0.08); color: #ffcbcb; border-color: rgba(255, 107, 107, 0.35);}
    .badge.info {background: rgba(88, 214, 255, 0.08); color: #c9efff; border-color: rgba(88, 214, 255, 0.35);}
    .badge.neutral {background: rgba(255, 255, 255, 0.03); color: var(--qs-text);}
    .recommendation-card, .detail-card {
        padding: 1rem 1.05rem;
    }
    .recommendation-title {
        font-size: 1.15rem;
        margin-bottom: 0.35rem;
    }
    .recommendation-subtitle {
        margin-bottom: 0.7rem;
    }
    .recommendation-grid {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 0.7rem;
        margin-top: 0.8rem;
    }
    .kv {
        border: 1px solid rgba(255, 255, 255, 0.06);
        border-radius: 12px;
        background: rgba(255, 255, 255, 0.02);
        padding: 0.7rem 0.8rem;
    }
    .kv .label {
        color: var(--qs-muted);
        font-size: 0.72rem;
        text-transform: uppercase;
        letter-spacing: 0.12em;
        margin-bottom: 0.22rem;
    }
    .kv .value {
        color: var(--qs-text);
        font-size: 0.95rem;
        font-weight: 700;
        line-height: 1.35;
    }
    .footer-note {
        margin-top: 1.4rem;
        padding: 0.9rem 0 0;
        border-top: 1px solid rgba(255, 255, 255, 0.07);
        color: var(--qs-muted);
        font-size: 0.82rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def _chip(text: str, tone: str = "neutral") -> str:
    return f'<span class="chip {tone}">{escape(text)}</span>'


def _badge(text: str, tone: str = "neutral") -> str:
    return f'<span class="badge {tone}">{escape(text)}</span>'


def _stat_card(label: str, value: str, note: str = "", accent: bool = False) -> str:
    accent_class = " accent" if accent else ""
    note_html = f'<div class="stat-note">{escape(note)}</div>' if note else ""
    return (
        f'<div class="stat-card{accent_class}">'
        f'<div class="stat-label">{escape(label)}</div>'
        f'<div class="stat-value">{escape(value)}</div>'
        f'{note_html}'
        f'</div>'
    )


def _summary_card(label: str, value: str, note: str = "", accent: bool = False) -> str:
    accent_class = " accent" if accent else ""
    note_html = f'<div class="stat-note">{escape(note)}</div>' if note else ""
    return (
        f'<div class="summary-card{accent_class}">'
        f'<div class="stat-label">{escape(label)}</div>'
        f'<div class="stat-value small">{escape(value)}</div>'
        f'{note_html}'
        f'</div>'
    )


def _key_value(label: str, value: str) -> str:
    return (
        '<div class="kv">'
        f'<div class="label">{escape(label)}</div>'
        f'<div class="value">{escape(value)}</div>'
        '</div>'
    )


def _display_score(value: object) -> str:
    return f"{safe_float(value, 0.0):.0f}"


def _severity_counts(rows: list[dict[str, object]]) -> dict[str, int]:
    counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for row in rows:
        severity = severity_of(row)
        if severity in counts:
            counts[severity] += 1
    return counts


def _priority_counts(rows: list[dict[str, object]]) -> dict[str, int]:
    counts = {"IMMEDIATE": 0, "HIGH": 0, "PLANNED": 0, "LOW": 0}
    for row in rows:
        priority = priority_of(row)
        if priority in counts:
            counts[priority] += 1
    return counts


def _priority_rank(priority: str) -> int:
    order = {"IMMEDIATE": 0, "HIGH": 1, "PLANNED": 2, "LOW": 3}
    return order.get(priority.upper(), 4)


def _tone_for_severity(severity: str) -> str:
    return {"LOW": "good", "MEDIUM": "warn", "HIGH": "danger", "CRITICAL": "danger"}.get(severity.upper(), "neutral")


def _tone_for_priority(priority: str) -> str:
    return {"IMMEDIATE": "danger", "HIGH": "warn", "PLANNED": "info", "LOW": "good"}.get(priority.upper(), "neutral")


def _top_migration_finding(rows: list[dict[str, object]]) -> dict[str, object] | None:
    if not rows:
        return None
    return sorted(
        rows,
        key=lambda finding: (
            _priority_rank(priority_of(finding)),
            -safe_float(finding.get("risk_score"), 0.0),
            str(finding.get("file", "")),
            int(finding.get("line", 0) or 0),
        ),
    )[0]


SIMULATION_TARGET_ROLE = {
    "ML-KEM-768": "key_establishment",
    "X25519 + ML-KEM": "key_establishment",
    "ML-DSA": "signature",
    "SLH-DSA": "signature",
    "AES-256": "encryption",
    "SHA-256": "hash",
}

SIMULATION_ROLE_LABELS = {
    "key_establishment": "Key establishment",
    "signature": "Digital signature",
    "encryption": "Encryption",
    "hash": "Hash / digest",
}


def _simulation_candidates_for_finding(finding: dict[str, object]) -> list[str]:
    candidates: list[str] = []
    for target in SUPPORTED_TARGETS:
        try:
            simulate_migration(finding, target)
        except ValueError:
            continue
        candidates.append(target)
    return candidates


def _simulation_roles_for_targets(targets: list[str]) -> list[str]:
    roles: list[str] = []
    for target in targets:
        role = SIMULATION_TARGET_ROLE.get(target)
        if role and role not in roles:
            roles.append(role)
    return roles


def _simulation_role_label(role: str) -> str:
    return SIMULATION_ROLE_LABELS.get(role, role.replace("_", " ").title())


def _simulation_target_label(target: str) -> str:
    config = SUPPORTED_TARGETS.get(target, {})
    label = config.get("label") if isinstance(config, dict) else None
    return str(label) if label else target


def _selected_target_for_role(targets: list[str], role: str | None) -> list[str]:
    if role is None:
        return []
    return [target for target in targets if SIMULATION_TARGET_ROLE.get(target) == role]


def _source_label() -> str:
    return str(st.session_state.get("qs_dashboard_last_scan_source", "local"))


def _source_display() -> str:
    return "GitHub Repository" if _source_label() == "github" else "Local Project"


def _scan_github_repository(repository_url: str, inventory_path: str) -> None:
    repository_path = None
    temporary_directory = None

    try:
        repository_path, temporary_directory = clone_public_repository(repository_url)
        run_analysis_pipeline(
            repository_path,
            repository_url,
            inventory_output_path=inventory_path,
        )
    finally:
        if temporary_directory is not None:
            temporary_directory.cleanup()


with st.sidebar:
    st.markdown("<div class='section-label'>QuantumShield</div>", unsafe_allow_html=True)
    st.markdown("<div class='section-h2'>PQC Readiness</div>", unsafe_allow_html=True)
    st.caption("Continuous visibility into your post-quantum cryptographic posture.")
    source_mode = st.radio(
        "Source",
        ["Local Project", "GitHub Repository"],
        horizontal=True,
        key="qs_dashboard_source_mode",
    )
    if source_mode == "GitHub Repository":
        github_url = st.text_input(
            "Repository URL",
            st.session_state.get("qs_dashboard_github_url", "https://github.com/OWNER/REPOSITORY"),
            help="Public HTTPS GitHub repository URL",
            key="qs_dashboard_github_url",
        )
        scan_github = st.button("Scan GitHub Repository", use_container_width=True)
        st.divider()
        st.caption("CI/CD Integration")

        ci_status = st.session_state.get("qs_dashboard_ci_status", "NOT INSTALLED")
        workflow_label = "INSTALLED ✓" if ci_status == "INSTALLED" else "NOT INSTALLED"

        st.write(f"QuantumShield workflow: {workflow_label}")

        if ci_status == "INSTALLED":
            st.caption("Pull requests can be scanned automatically and SARIF findings uploaded to GitHub Code Scanning.")
        else:
            st.caption("Install the workflow to scan repositories automatically through GitHub Actions.")
        if ci_status == "INSTALLED":
            st.caption("Workflow: .github/workflows/quantumshield.yml")
        github_token = st.text_input(
            "GitHub Personal Access Token",
            type="password",
            help="Used only to install the QuantumShield workflow into the selected repository.",
            key="qs_dashboard_github_token",
        )

        st.caption("Used only for workflow installation.")
        install_ci = st.button("Install QuantumShield CI/CD", use_container_width=True, key="qs_dashboard_install_ci")
        if install_ci:
            if not github_token:
                st.error("Enter a GitHub token to install the workflow.")
            elif not is_github_repository_url(github_url):
                st.error("Enter a public HTTPS GitHub repository URL first.")
            else:
                workflow_path = PROJECT_ROOT / ".github" / "workflows" / "quantumshield.yml"
                workflow_content = workflow_path.read_text(encoding="utf-8")
                try:
                    result = install_quantumshield_workflow(github_url, github_token, workflow_content)
                except GitHubActionsInstallError as exc:
                    st.error(str(exc))
                else:
                    st.session_state["qs_dashboard_ci_status"] = result["status"]
                    st.session_state["qs_dashboard_ci_workflow"] = result.get("workflow_path", ".github/workflows/quantumshield.yml")
                    if result["status"] == "INSTALLED":
                        st.success("QuantumShield CI/CD workflow installed.")
                    else:
                        st.info("QuantumShield CI/CD workflow is already installed.")
        inventory_path = "output/inventory.json"
        risk_path = "output/risk_report.json"
        migration_path = "output/migration_plan.json"
    else:
        inventory_path = st.text_input(
            "Inventory artifact",
            "output/inventory.json",
            help="Feature 01 output",
            key="qs_dashboard_inventory_path",
        )
        risk_path = st.text_input(
            "Risk artifact",
            "output/risk_report.json",
            help="Feature 02 output",
            key="qs_dashboard_risk_path",
        )
        migration_path = st.text_input(
            "Migration artifact",
            "output/migration_plan.json",
            help="Feature 03 output",
            key="qs_dashboard_migration_path",
        )
        refresh = st.button("Refresh artifacts", use_container_width=True)
    st.divider()
    st.caption(f"Source: {_source_display()}")
    source_detail = st.session_state.get("qs_dashboard_last_scan_url", "")
    if source_detail:
        st.caption(source_detail)
    st.caption("The dashboard only reads these JSON artifacts. It does not rescan code or recompute risk.")

if source_mode == "GitHub Repository" and scan_github:
    if not is_github_repository_url(github_url):
        st.error("Enter a public HTTPS GitHub repository URL, such as https://github.com/owner/repository.")
    try:
        _scan_github_repository(github_url, inventory_path)
    except GitHubRepositoryError as exc:
        st.error(str(exc))
        st.session_state["qs_dashboard_scan_status"] = "error"
    except (OSError, ValueError, RuntimeError) as exc:
        st.error(str(exc))
        st.session_state["qs_dashboard_scan_status"] = "error"
    else:
        st.session_state["qs_dashboard_last_scan_source"] = "github"
        st.session_state["qs_dashboard_last_scan_url"] = github_url
        st.session_state["qs_dashboard_scan_status"] = "success"
        st.rerun()

if source_mode == "Local Project" and refresh:
    st.rerun()

try:
    inventory = load_json(inventory_path)
    risk = load_json(risk_path)
    migration = load_json(migration_path)
except DashboardDataError as exc:
    st.error(str(exc))
    st.info("Run Features 01-03 first, or change the artifact paths in the sidebar.")
    st.stop()

inventory_rows = inventory_findings(inventory)
risk_rows = risk_findings(risk)
migration_rows = migration_findings(migration)
counts = metric_counts(inventory_rows, risk_rows, migration_rows)
severity_counts = _severity_counts(risk_rows)
priority_counts = _priority_counts(migration_rows)
readiness_data = readiness(risk)
readiness_score = readiness_data.get("score")
readiness_label = readiness_data.get("label", "UNKNOWN")
top_migration = _top_migration_finding(migration_rows)

st.markdown(
        f"""
    <div class="hero">
      <div class="hero-eyebrow">QuantumShield</div>
      <h1>Post-Quantum Cryptography Readiness</h1>
      <p>Discover cryptographic exposure. Quantify quantum risk. Plan the migration.</p>
      <div class="hero-meta">
        <span class="chip success">Artifacts loaded</span>
        <span class="chip info">Cryptographic inventory</span>
        <span class="chip info">Quantum risk assessment</span>
        <span class="chip info">Migration planning</span>
                <span class="chip info">Source: {_source_display()}</span>
        <span class="chip warn">Assessment dashboard</span>
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)

overview_cols = st.columns([1.2, 1, 1, 1, 1, 1])
overview_cards = [
    _stat_card(
        "PQC readiness",
        f"{_display_score(readiness_score)}/100",
        f"{readiness_label} · Strong baseline — migration still required",
        accent=True,
    ),
    _stat_card("Crypto assets", str(counts["total"]), "Inventory findings loaded"),
    _stat_card("Quantum safe", str(counts["quantum_safe"]), "Feature 02 assessment"),
    _stat_card("Classical / vulnerable", str(counts["classical_vulnerable"]), "Needs migration attention"),
    _stat_card("Medium risk", str(severity_counts["MEDIUM"]), "Risk distribution"),
    _stat_card("High / critical", str(severity_counts["HIGH"] + severity_counts["CRITICAL"]), "Escalated findings"),
]
for column, card in zip(overview_cols, overview_cards):
    with column:
        st.markdown(card, unsafe_allow_html=True)

if readiness_score is not None:
    readiness_value = max(0.0, min(100.0, safe_float(readiness_score)))
    st.markdown(
        f"""
        <div class="summary-card accent">
          <div class="stat-label">Readiness posture</div>
          <div class="stat-value small">{_display_score(readiness_score)}/100</div>
          <div class="stat-note">
                Higher is better. The score reflects the weighted assessment across detected cryptographic assets.
                Migration is still required for classical vulnerable mechanisms.
          </div>
          <div class="progress-track"><div class="progress-fill" style="width: {readiness_value:.1f}%;"></div></div>
        </div>
        """,
        unsafe_allow_html=True,
    )

st.markdown(
    """
    <div class="stage-row">
      <div class="stage-card"><div class="stage-label">DISCOVER</div><div class="stage-title">Cryptographic inventory</div><div class="stage-body">What cryptography exists and where it lives.</div></div>
      <div class="stage-card"><div class="stage-label">ASSESS</div><div class="stage-title">Quantum risk</div><div class="stage-body">How exposed each asset is under the current model.</div></div>
      <div class="stage-card"><div class="stage-label">PRIORITIZE</div><div class="stage-title">Migration ordering</div><div class="stage-body">Which assets deserve attention first.</div></div>
      <div class="stage-card"><div class="stage-label">MIGRATE</div><div class="stage-title">Recommendation plan</div><div class="stage-body">What to change and why.</div></div>
    </div>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    "<div class='section-label'>Discover</div><div class='section-h2'>Crypto inventory</div><div class='section-lead'>Feature 01-owned fields only. No risk scores are duplicated here.</div>",
    unsafe_allow_html=True,
)

inventory_table = [
    {
        "Algorithm": finding.get("algorithm", "Unknown"),
        "Category": finding.get("category", "Unknown"),
        "Location": finding_location(finding),
        "Detection Method": finding.get("detection_method", ""),
        "Context": finding.get("context", ""),
    }
    for finding in inventory_rows
]

if inventory_table:
    st.dataframe(pd.DataFrame(inventory_table), use_container_width=True, hide_index=True)
else:
    st.info("No inventory findings available.")

st.markdown(
    "<div class='section-label'>Assess</div><div class='section-h2'>Risk landscape</div><div class='section-lead'>Feature 02 risk scores, severity, and explainability artifacts stay intact.</div>",
    unsafe_allow_html=True,
)

assess_left, assess_right = st.columns([1.1, 0.9])

with assess_left:
    distribution = pd.DataFrame(
        {
            "Severity": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
            "Count": [severity_counts["LOW"], severity_counts["MEDIUM"], severity_counts["HIGH"], severity_counts["CRITICAL"]],
        }
    ).set_index("Severity")
    st.bar_chart(distribution, y="Count", use_container_width=True)

with assess_right:
    top_risk_subset = top_risks(risk_rows, limit=4)
    if top_risk_subset:
        st.markdown("<div class='section-label'>Highest risk assets</div>", unsafe_allow_html=True)
        for finding in top_risk_subset:
            severity = severity_of(finding)
            st.markdown(
                f"""
                <div class="detail-card">
                  <div style="display:flex;justify-content:space-between;gap:0.75rem;align-items:flex-start;flex-wrap:wrap;">
                    <div>
                      <div class="recommendation-title">{escape(str(finding.get('algorithm', 'Unknown')))}</div>
                      <div class="card-subtitle">{escape(finding_location(finding))}</div>
                    </div>
                    {_badge(severity, _tone_for_severity(severity))}
                  </div>
                  <div class="recommendation-grid">
                    {_key_value('Risk score', _display_score(finding.get('risk_score')))}
                    {_key_value('Quantum safe', 'Yes' if quantum_safe_of(finding) else 'No')}
                  </div>
                </div>
                <div style="height:0.55rem"></div>
                """,
                unsafe_allow_html=True,
            )
    else:
        st.info("No risk findings available.")

risk_table = [
    {
        "Algorithm": finding.get("algorithm", "Unknown"),
        "Location": finding_location(finding),
        "Risk Score": finding.get("risk_score", ""),
        "Severity": severity_of(finding),
        "Sensitivity": finding.get("sensitivity", ""),
        "Lifetime": finding.get("lifetime", ""),
        "Exposure": finding.get("exposure", ""),
    }
    for finding in top_risks(risk_rows, limit=max(10, len(risk_rows)))
]

if risk_table:
    st.dataframe(pd.DataFrame(risk_table), use_container_width=True, hide_index=True)
    with st.expander("Explainability details", expanded=False):
        for finding in top_risks(risk_rows, limit=5):
            explanation = finding.get("risk_explanation", {})
            risk_factors = finding.get("risk_factors", {})
            st.markdown(
                f"""
                <div class="detail-card">
                  <div class="recommendation-title">{escape(str(finding.get('algorithm', 'Unknown')))}</div>
                  <div class="card-subtitle">{escape(finding_location(finding))}</div>
                  <div style="margin-top:0.6rem;">{_badge(severity_of(finding), _tone_for_severity(severity_of(finding)))}</div>
                  <div style="margin-top:0.8rem;">{_key_value('Risk score', _display_score(finding.get('risk_score')))}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if isinstance(explanation, dict) and explanation:
                st.caption(
                    "Algorithm: " + str(explanation.get("algorithm", ""))
                    + " | Sensitivity: " + str(explanation.get("sensitivity", ""))
                    + " | Lifetime: " + str(explanation.get("lifetime", ""))
                    + " | Exposure: " + str(explanation.get("exposure", ""))
                )
            if isinstance(risk_factors, dict) and risk_factors:
                st.caption("Risk factors: " + ", ".join(f"{k}={v}" for k, v in risk_factors.items()))
else:
    st.info("No risk findings available.")

st.markdown(
    "<div class='section-label'>Simulate</div><div class='section-h2'>Migration What-If</div><div class='section-lead'>Model the expected risk impact of replacing a cryptographic mechanism before making production changes.</div>",
    unsafe_allow_html=True,
)

if not risk_rows:
    st.warning("No risk findings are available for simulation.")
else:
    simulation_options = [
        f"{index + 1}. {finding.get('algorithm', 'Unknown')} - {finding_location(finding)}"
        for index, finding in enumerate(risk_rows)
    ]
    selected_simulation_label = st.selectbox(
        "Select a crypto asset / finding",
        simulation_options,
        index=0,
        key="qs_simulation_finding",
    )
    selected_simulation_index = simulation_options.index(selected_simulation_label)
    selected_simulation_finding = risk_rows[selected_simulation_index]

    compatible_targets = _simulation_candidates_for_finding(selected_simulation_finding)
    compatible_roles = _simulation_roles_for_targets(compatible_targets)

    summary_cols = st.columns([1.15, 0.85])
    with summary_cols[0]:
        role_note = (
            "Role could not be determined automatically."
            if len(compatible_roles) > 1
            else _simulation_role_label(compatible_roles[0])
            if compatible_roles
            else "No compatible role could be determined."
        )
        st.markdown(
            f"""
            <div class="detail-card">
              <div class="section-label">Selected finding</div>
              <div class="recommendation-title">{escape(str(selected_simulation_finding.get('algorithm', 'Unknown')))}</div>
              <div class="recommendation-subtitle">{escape(finding_location(selected_simulation_finding))}</div>
              <div style="display:flex;gap:0.4rem;flex-wrap:wrap;margin-bottom:0.8rem;">
                {_badge(severity_of(selected_simulation_finding), _tone_for_severity(severity_of(selected_simulation_finding)))}
                {_badge(_display_score(selected_simulation_finding.get('risk_score')) + ' / 100', 'info')}
              </div>
              <div class="recommendation-grid">
                {_key_value('Algorithm', str(selected_simulation_finding.get('algorithm', 'Unknown')))}
                {_key_value('File / location', finding_location(selected_simulation_finding))}
                {_key_value('Current risk score', f"{_display_score(selected_simulation_finding.get('risk_score'))} / 100")}
                {_key_value('Current severity', severity_of(selected_simulation_finding))}
                {_key_value('Inferred role', role_note)}
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with summary_cols[1]:
        if compatible_roles:
            if len(compatible_roles) > 1:
                role_choices = [
                    (role, _simulation_role_label(role))
                    for role in compatible_roles
                    if role in {"key_establishment", "signature", "encryption"}
                ]
                if role_choices:
                    st.warning("Role could not be determined automatically.")
                    role_labels = ["Select a role..."] + [label for _, label in role_choices]
                    selected_role_label = st.selectbox(
                        "Use case role",
                        role_labels,
                        key="qs_simulation_role",
                    )
                    selected_role = next(
                        (
                            role
                            for role, label in role_choices
                            if label == selected_role_label
                        ),
                        None,
                    ) if selected_role_label != "Select a role..." else None
                else:
                    selected_role = compatible_roles[0]
            else:
                selected_role = compatible_roles[0]

            target_options = [
                target
                for target in compatible_targets
                if SIMULATION_TARGET_ROLE.get(target) == selected_role
            ] if selected_role else []

            if selected_role and target_options:
                selected_target = st.selectbox(
                    "Proposed migration target",
                    target_options,
                    format_func=_simulation_target_label,
                    key="qs_simulation_target",
                )
            else:
                selected_target = None
                if len(compatible_roles) > 1 and selected_role is None:
                    st.info("Select a role to see compatible targets.")
                elif not target_options:
                    st.warning("No compatible migration targets are available for this finding.")
        else:
            selected_role = None
            selected_target = None
            st.warning("No compatible migration targets are available for this finding.")

        simulation_signature = (selected_simulation_index, selected_role, selected_target)
        stored_signature = st.session_state.get("qs_simulation_signature")
        if stored_signature != simulation_signature:
            st.session_state.pop("qs_simulation_result", None)

        if selected_target and st.button("Simulate Migration", key="qs_simulation_button", use_container_width=True):
            try:
                simulation_result = simulate_from_report(risk, selected_simulation_index, selected_target)
            except (IndexError, ValueError) as exc:
                st.error(str(exc))
            else:
                st.session_state["qs_simulation_signature"] = simulation_signature
                st.session_state["qs_simulation_result"] = simulation_result

        simulation_result = st.session_state.get("qs_simulation_result")
        if simulation_result and st.session_state.get("qs_simulation_signature") == simulation_signature:
            simulation = simulation_result.get("simulation", {}) if isinstance(simulation_result, dict) else {}
            current = simulation.get("current", {}) if isinstance(simulation, dict) else {}
            proposed = simulation.get("proposed", {}) if isinstance(simulation, dict) else {}
            impact = simulation.get("impact", {}) if isinstance(simulation, dict) else {}

            current_severity = str(current.get("severity", severity_of(selected_simulation_finding)))
            proposed_severity = str(proposed.get("severity", "UNKNOWN"))
            current_risk = _display_score(current.get("risk_score", selected_simulation_finding.get("risk_score")))
            proposed_risk = _display_score(proposed.get("risk_score", 0))
            proposed_label = str(proposed.get("display_target", selected_target or proposed.get("algorithm", "Unknown")))

            st.markdown(
                f"""
                <div class="detail-card accent">
                  <div class="section-label">Simulation result</div>
                  <div style="display:grid;grid-template-columns:minmax(0,1fr) 0.12fr minmax(0,1fr);gap:0.8rem;align-items:center;">
                    <div class="detail-card">
                      <div class="recommendation-title">CURRENT</div>
                      <div class="recommendation-subtitle">{escape(str(current.get('algorithm', selected_simulation_finding.get('algorithm', 'Unknown'))))}</div>
                      <div style="display:flex;gap:0.4rem;flex-wrap:wrap;margin-bottom:0.7rem;">
                        {_badge(f"Risk: {current_risk} / 100", 'info')}
                        {_badge(current_severity, _tone_for_severity(current_severity))}
                      </div>
                      <div class="stat-note">{escape(finding_location(selected_simulation_finding))}</div>
                    </div>
                    <div style="text-align:center;color:var(--qs-cyan);font-size:1.8rem;font-weight:800;">↓</div>
                    <div class="detail-card accent">
                      <div class="recommendation-title">PROPOSED</div>
                      <div class="recommendation-subtitle">{escape(proposed_label)}</div>
                      <div style="display:flex;gap:0.4rem;flex-wrap:wrap;margin-bottom:0.7rem;">
                        {_badge(f"Risk: {proposed_risk} / 100", 'success')}
                        {_badge(proposed_severity, _tone_for_severity(proposed_severity))}
                      </div>
                      <div class="stat-note">{escape(str(proposed.get('algorithm', 'Unknown')))}</div>
                    </div>
                  </div>
                  <div class="recommendation-grid" style="margin-top:0.9rem;">
                    {_key_value('Risk reduction', f"{_display_score(impact.get('risk_reduction_points', 0))} points")}
                    {_key_value('Modeled reduction', f"{_display_score(impact.get('risk_reduction_percent', 0))}%")}
                    {_key_value('Severity change', str(impact.get('severity_change', 'UNKNOWN')))}
                    {_key_value('Role', _simulation_role_label(selected_role) if selected_role else 'Not specified')}
                  </div>
                  <div style="margin-top:0.9rem;" class="stat-note">Sensitivity, lifetime, and exposure remain unchanged.</div>
                  <div class="stat-note">Planning estimate only. Validate protocol compatibility, interoperability, performance, and key lifecycle requirements before production migration.</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        elif selected_target:
            st.info("Click Simulate Migration to generate the before/after comparison.")

st.markdown(
    "<div class='section-label'>Prioritize</div><div class='section-h2'>Migration priority</div><div class='section-lead'>Counts come directly from the Feature 03 plan and stay aligned with the source JSON.</div>",
    unsafe_allow_html=True,
)

priority_cards = st.columns(4)
for column, priority in zip(priority_cards, ["IMMEDIATE", "HIGH", "PLANNED", "LOW"]):
    with column:
        st.markdown(_summary_card(priority, str(priority_counts[priority]), "Migration plan priority bucket", accent=priority in {"IMMEDIATE", "HIGH"}), unsafe_allow_html=True)

priority_df = pd.DataFrame(
    {
        "Priority": ["IMMEDIATE", "HIGH", "PLANNED", "LOW"],
        "Count": [priority_counts["IMMEDIATE"], priority_counts["HIGH"], priority_counts["PLANNED"], priority_counts["LOW"]],
    }
).set_index("Priority")
st.bar_chart(priority_df, y="Count", use_container_width=True)

if top_migration:
    st.markdown("<div class='section-label'>Top action</div><div class='section-h2'>Top migration recommendation</div>", unsafe_allow_html=True)
    top_priority = priority_of(top_migration)
    top_severity = severity_of(top_migration)
    top_recommendation = top_migration.get("recommendation", {}) if isinstance(top_migration.get("recommendation"), dict) else {}
    recommendation_cols = st.columns([1.25, 0.75])
    with recommendation_cols[0]:
        st.markdown(
            f"""
            <div class="recommendation-card accent">
              <div style="display:flex;justify-content:space-between;gap:0.75rem;align-items:flex-start;flex-wrap:wrap;">
                <div>
                  <div class="recommendation-title">{escape(str(top_migration.get('algorithm', 'Unknown')))}</div>
                  <div class="recommendation-subtitle">{escape(finding_location(top_migration))}</div>
                </div>
                <div style="display:flex;gap:0.4rem;flex-wrap:wrap;justify-content:flex-end;">
                  {_badge(top_priority, _tone_for_priority(top_priority))}
                  {_badge(top_severity, _tone_for_severity(top_severity))}
                </div>
              </div>
              <div class="recommendation-grid">
                {_key_value('Target', target_of(top_migration))}
                {_key_value('Role', role_of(top_migration))}
                {_key_value('Risk score', _display_score(top_migration.get('risk_score')))}
                {_key_value('Confidence', confidence_of(top_migration))}
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with recommendation_cols[1]:
        st.markdown(_summary_card("Recommendation type", str(top_recommendation.get("migration_type", "Unknown")), "Nested recommendation object", accent=True), unsafe_allow_html=True)
        st.markdown(_summary_card("Role evidence", str(top_recommendation.get("role_evidence", "Not specified")), "Explainability from Feature 03"), unsafe_allow_html=True)

migration_table = [
    {
        "Priority": priority_of(finding),
        "Algorithm": finding.get("algorithm", "Unknown"),
        "Location": finding_location(finding),
        "Role": role_of(finding),
        "Target": target_of(finding),
        "Confidence": confidence_of(finding),
    }
    for finding in migration_rows
]

if migration_table:
    st.dataframe(pd.DataFrame(migration_table), use_container_width=True, hide_index=True)

    st.markdown(
        "<div class='section-label'>Migrate</div><div class='section-h2'>Recommendation detail panel</div><div class='section-lead'>Select an asset to inspect the nested Feature 03 recommendation fields.</div>",
        unsafe_allow_html=True,
    )
    options = [f"{i + 1}. {row['Algorithm']} - {row['Location']}" for i, row in enumerate(migration_table)]
    default_index = migration_rows.index(top_migration) if top_migration in migration_rows else 0
    selected = st.selectbox("Select an asset", options, index=default_index)
    selected_index = options.index(selected)
    selected_finding = migration_rows[selected_index]
    selected_recommendation = selected_finding.get("recommendation", {}) if isinstance(selected_finding.get("recommendation"), dict) else {}

    detail_cols = st.columns([1.05, 0.95])
    with detail_cols[0]:
        st.markdown(
            f"""
            <div class="detail-card">
              <div class="section-label">Selected recommendation</div>
              <div class="recommendation-title">{escape(str(selected_finding.get('algorithm', 'Unknown')))}</div>
              <div class="recommendation-subtitle">{escape(finding_location(selected_finding))}</div>
              <div style="display:flex;gap:0.4rem;flex-wrap:wrap;margin-bottom:0.8rem;">
                {_badge(priority_of(selected_finding), _tone_for_priority(priority_of(selected_finding)))}
                {_badge(confidence_of(selected_finding), 'info')}
                {_badge(role_of(selected_finding), 'neutral')}
              </div>
              <div class="recommendation-grid">
                {_key_value('Priority', priority_of(selected_finding))}
                {_key_value('Role', role_of(selected_finding))}
                {_key_value('Confidence', confidence_of(selected_finding))}
                {_key_value('Target', target_of(selected_finding))}
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with detail_cols[1]:
        st.markdown(_summary_card("Why this recommendation", str(selected_recommendation.get("rationale", rationale_of(selected_finding)) or "Not specified"), "Feature 03 explanation", accent=True), unsafe_allow_html=True)
        actions = actions_of(selected_finding)
        if actions:
            actions_html = "<br/>".join(f"- {escape(action)}" for action in actions)
            st.markdown(
                f"""
                <div class="detail-card">
                  <div class="stat-label">Recommended actions</div>
                  <div class="stat-note" style="line-height:1.55;">{actions_html}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        with st.expander("Technical recommendation fields", expanded=False):
            st.write(
                {
                    "migration_type": selected_recommendation.get("migration_type"),
                    "priority": selected_recommendation.get("priority"),
                    "confidence": selected_recommendation.get("confidence"),
                    "role": selected_recommendation.get("role"),
                    "role_evidence": selected_recommendation.get("role_evidence"),
                }
            )
else:
    st.info("No migration recommendations available.")

st.markdown(
    "<div class='section-label'>Roadmap</div><div class='section-h2'>PQC Migration Roadmap</div><div class='section-lead'>A phased path from cryptographic discovery to continuous post-quantum agility.</div>",
    unsafe_allow_html=True,
)

roadmap = migration.get("roadmap", {})
phases = roadmap.get("phases", []) if isinstance(roadmap, dict) else []
roadmap_lookup: dict[str, dict[str, object]] = {}
for phase in phases:
    if isinstance(phase, dict):
        roadmap_lookup[str(phase.get("name", ""))] = phase

roadmap_order = ["DISCOVER", "PREPARE", "TRANSITION", "RETIRE", "CONTINUOUS_AGILITY"]
roadmap_labels = ["DISCOVER", "PREPARE", "TRANSITION", "RETIRE", "CONTINUOUS AGILITY"]
roadmap_cards = st.columns(len(roadmap_order))
for column, key, label in zip(roadmap_cards, roadmap_order, roadmap_labels):
    phase = roadmap_lookup.get(key, {})
    description = str(phase.get("description", "")) if isinstance(phase, dict) else ""
    with column:
        st.markdown(_summary_card(label, "", description or "Roadmap phase from Feature 03", accent=key in {"DISCOVER", "TRANSITION"}), unsafe_allow_html=True)

if phases:
    for index, phase in enumerate(phases, start=1):
        if isinstance(phase, dict):
            name = phase.get("name", f"Phase {index}")
            description = phase.get("description", "")
            actions = phase.get("actions", [])
            with st.expander(f"Phase {index} - {name}", expanded=index == 1):
                if description:
                    st.write(description)
                if isinstance(actions, list) and actions:
                    for action in actions:
                        st.markdown(f"- {action}")
        else:
            st.write(phase)
else:
    fallback = [
        ("DISCOVER", "Identify and validate high-risk crypto assets."),
        ("PREPARE", "Introduce crypto-agile interfaces and identify protocol dependencies."),
        ("TRANSITION", "Deploy appropriate PQC or hybrid mechanisms."),
        ("RETIRE", "Remove or deprecate legacy classical mechanisms after compatibility validation."),
        ("CONTINUOUS AGILITY", "Continue inventory and reassessment as standards and systems evolve."),
    ]
    for name, description in fallback:
        st.markdown(f"**{name}** - {description}")

st.markdown(
    """
    <div class="footer-note">
        <strong>QuantumShield</strong> - Post-Quantum Readiness Assessment<br/>
        Recommendations are planning guidance based on detected cryptographic context and risk factors.
        Validate protocol, certificate, interoperability, and key-lifecycle requirements before production changes.
    </div>
    """,
    unsafe_allow_html=True,
)
