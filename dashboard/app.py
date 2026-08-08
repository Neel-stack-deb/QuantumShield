from __future__ import annotations

from pathlib import Path
import sys

import pandas as pd
import streamlit as st

# Allows `streamlit run dashboard/app.py` from the project root.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dashboard.data import (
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
    risk_distribution,
    risk_findings,
    role_of,
    safe_float,
    severity_of,
    target_of,
    top_risks,
)

st.set_page_config(
    page_title="QuantumShield",
    page_icon="⚛",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .block-container {padding-top: 1.5rem; padding-bottom: 2rem;}
    .hero {
        padding: 1.1rem 1.25rem;
        border: 1px solid rgba(128,128,128,.25);
        border-radius: 14px;
        margin-bottom: 1rem;
    }
    .muted {color: rgba(128,128,128,.95);}
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("QuantumShield")
st.caption("PQC readiness dashboard — visualization over Features 01–03")

with st.sidebar:
    st.header("Artifacts")
    inventory_path = st.text_input(
        "Inventory",
        "output/inventory.json",
        help="Feature 01 output",
    )
    risk_path = st.text_input(
        "Risk report",
        "output/risk_report.json",
        help="Feature 02 output",
    )
    migration_path = st.text_input(
        "Migration plan",
        "output/migration_plan.json",
        help="Feature 03 output",
    )
    st.divider()
    st.caption("The dashboard only reads these JSON artifacts. It does not rescan code or recompute risk.")

try:
    inventory = load_json(inventory_path)
    risk = load_json(risk_path)
    migration = load_json(migration_path)
except DashboardDataError as exc:
    st.error(str(exc))
    st.info(
        "Run Features 01–03 first, or change the artifact paths in the sidebar."
    )
    st.stop()

inventory_rows = inventory_findings(inventory)
risk_rows = risk_findings(risk)
migration_rows = migration_findings(migration)
counts = metric_counts(inventory_rows, risk_rows, migration_rows)

readiness_data = readiness(risk)
readiness_score = readiness_data.get("score")
readiness_label = readiness_data.get("label", "UNKNOWN")

st.markdown(
    '<div class="hero"><h2>From discovery → risk → migration</h2>'
    '<div class="muted">One view over the artifacts already produced by QuantumShield.</div></div>',
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------------
# Overview
# ---------------------------------------------------------------------------
st.header("Overview")

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Crypto assets", counts["total"])
c2.metric("Quantum-safe", counts["quantum_safe"])
c3.metric("Classical vulnerable", counts["classical_vulnerable"])
c4.metric("Critical", counts["critical"])
c5.metric("High", counts["high"])

if readiness_score is not None:
    score = safe_float(readiness_score)
    st.progress(max(0.0, min(100.0, score)) / 100.0)
    st.metric("PQC readiness", f"{score:.0f}/100", readiness_label)

left, right = st.columns(2)

with left:
    st.subheader("Risk distribution")
    distribution = risk_distribution(risk_rows)
    if distribution:
        chart_df = pd.DataFrame(distribution).set_index("severity")
        st.bar_chart(chart_df, y="count", use_container_width=True)
    else:
        st.info("No risk findings available.")

with right:
    st.subheader("Migration priorities")
    priority_df = pd.DataFrame(
        {
            "Priority": ["IMMEDIATE", "HIGH", "PLANNED", "LOW"],
            "Count": [
                counts["migration_immediate"],
                counts["migration_high"],
                counts["migration_planned"],
                counts["migration_low"],
            ],
        }
    )
    visible_priority_df = priority_df[priority_df["Count"] > 0].set_index("Priority")
    if visible_priority_df.empty:
        st.info("No migration priorities were generated.")
    else:
        st.bar_chart(visible_priority_df, y="Count", use_container_width=True)

# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------
st.header("Crypto Inventory")

inventory_table = []
for finding in inventory_rows:
    inventory_table.append(
        {
            "Algorithm": finding.get("algorithm", "Unknown"),
            "Category": finding.get("category", "Unknown"),
            "Location": finding_location(finding),
            "Detection": finding.get("detection_method", ""),
            "Context": finding.get("context", ""),
        }
    )

if inventory_table:
    st.dataframe(
        pd.DataFrame(inventory_table),
        use_container_width=True,
        hide_index=True,
    )
else:
    st.info("No inventory findings available.")

# ---------------------------------------------------------------------------
# Risk Analysis
# ---------------------------------------------------------------------------
st.header("Risk Analysis")

risk_table = []
for finding in top_risks(risk_rows, limit=max(10, len(risk_rows))):
    risk_table.append(
        {
            "Algorithm": finding.get("algorithm", "Unknown"),
            "Location": finding_location(finding),
            "Score": finding.get("risk_score", ""),
            "Severity": severity_of(finding),
            "Sensitivity": finding.get("sensitivity", ""),
            "Lifetime": finding.get("lifetime", ""),
            "Exposure": finding.get("exposure", ""),
        }
    )

if risk_table:
    st.dataframe(
        pd.DataFrame(risk_table),
        use_container_width=True,
        hide_index=True,
    )

    score_rows = [
        {
            "Asset": f"{f.get('algorithm', 'Unknown')} — {finding_location(f)}",
            "Risk score": safe_float(f.get("risk_score"), 0),
        }
        for f in top_risks(risk_rows, limit=10)
    ]
    if score_rows:
        st.subheader("Highest risk assets")
        st.bar_chart(
            pd.DataFrame(score_rows).set_index("Asset"),
            y="Risk score",
            horizontal=True,
            use_container_width=True,
        )
else:
    st.info("No risk findings available.")

# ---------------------------------------------------------------------------
# Migration Plan
# ---------------------------------------------------------------------------
st.header("Migration Plan")

migration_table = []
for finding in migration_rows:
    migration_table.append(
        {
            "Priority": priority_of(finding),
            "Algorithm": finding.get("algorithm", "Unknown"),
            "Location": finding_location(finding),
            "Role": role_of(finding),
            "Target": target_of(finding),
            "Confidence": confidence_of(finding),
        }
    )

if migration_table:
    st.dataframe(
        pd.DataFrame(migration_table),
        use_container_width=True,
        hide_index=True,
    )

    st.subheader("Recommendation details")
    options = [
        f"{i + 1}. {row['Algorithm']} — {row['Location']}"
        for i, row in enumerate(migration_table)
    ]
    selected = st.selectbox("Select an asset", options)
    selected_index = options.index(selected)
    selected_finding = migration_rows[selected_index]

    st.write(
        f"**Priority:** {priority_of(selected_finding)}  \\n"
        f"**Role:** {role_of(selected_finding)}  \\n"
        f"**Confidence:** {confidence_of(selected_finding)}"
    )

    st.markdown(f"**Target**  \\n{target_of(selected_finding)}")

    rationale = rationale_of(selected_finding)
    if rationale:
        st.markdown(f"**Why this recommendation**  \\n{rationale}")

    actions = actions_of(selected_finding)
    if actions:
        st.markdown("**Recommended actions**")
        for action in actions:
            st.markdown(f"- {action}")

else:
    st.info("No migration recommendations available.")

# ---------------------------------------------------------------------------
# Roadmap
# ---------------------------------------------------------------------------
st.header("Migration Roadmap")

roadmap = migration.get("roadmap", {})
phases = roadmap.get("phases", []) if isinstance(roadmap, dict) else []

if phases:
    for index, phase in enumerate(phases, start=1):
        if isinstance(phase, dict):
            name = phase.get("name", f"Phase {index}")
            description = phase.get("description", "")
            with st.expander(f"Phase {index} — {name}", expanded=index == 1):
                if description:
                    st.write(description)
                actions = phase.get("actions", [])
                if isinstance(actions, list):
                    for action in actions:
                        st.markdown(f"- {action}")
        else:
            st.write(phase)
else:
    # Keep the dashboard useful for any older Feature 03 output that only
    # exposes the roadmap concept but not structured phase objects.
    fallback = [
        ("DISCOVER", "Identify and validate high-risk crypto assets."),
        ("PREPARE", "Introduce crypto-agile interfaces and identify protocol dependencies."),
        ("TRANSITION", "Deploy appropriate PQC or hybrid mechanisms."),
        ("RETIRE", "Remove or deprecate legacy classical mechanisms after compatibility validation."),
        ("CONTINUOUS AGILITY", "Continue inventory and reassessment as standards and systems evolve."),
    ]
    for name, description in fallback:
        st.markdown(f"**{name}** — {description}")

st.divider()
st.caption(
    "QuantumShield Feature 04 • Read-only visualization layer • "
    "Discovery, risk assessment, and migration logic remain in Features 01–03."
)
