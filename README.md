# QuantumShield

### Post-Quantum Cryptography Readiness & Migration Intelligence

> **Discover cryptography. Quantify quantum risk. Prioritize migration.**

QuantumShield is a developer-focused security tool that turns cryptographic discovery into an explainable post-quantum migration workflow.

```text
Source Code
    |
    v
[01 DISCOVER]  --> inventory.json
    |
    v
[02 ASSESS]   --> risk_report.json
    |
    v
[03 PRIORITIZE] --> migration_plan.json
    |
    v
[04 VISUALIZE] --> Streamlit Dashboard
```

## The Problem

Post-quantum migration is not simply a matter of finding RSA or ECC.

Teams need to know:

1. **What cryptography exists?**
2. **Which assets matter most?**
3. **What should be migrated first?**
4. **What should engineers actually do?**

QuantumShield connects those questions into one workflow.

---

## Core Capabilities

### 01 — Cryptographic Discovery

QuantumShield recursively scans a project and identifies cryptographic usage.

Supported families include:

- RSA and common key sizes
- ECDSA / ECDH / ECC
- P-256 / P-384 / P-521
- X25519
- MD5 / SHA-1 / SHA-2 family
- AES / ChaCha20 indicators
- ML-KEM / Kyber
- ML-DSA / Dilithium
- SLH-DSA / SPHINCS+
- X25519 + ML-KEM hybrid usage

A discovery finding preserves engineering context:

```json
{
  "algorithm": "RSA-2048",
  "category": "asymmetric",
  "file": "auth.py",
  "line": 4,
  "context": "key = RSA.generate(2048)",
  "detection_method": "regex"
}
```

The discovery layer does **not** calculate risk or migration recommendations.

---

### 02 — Explainable Quantum Risk Assessment

The inventory is consumed by a deterministic risk engine.

```text
Algorithm Risk
      +
Sensitivity
      +
Confidentiality Lifetime
      +
Exposure
      |
      v
Transparent Risk Model
      |
      v
0–100 Risk Score
      |
      v
Severity + PQC Readiness
```

The model considers:

- algorithm quantum risk
- data sensitivity
- confidentiality lifetime
- exposure

This is especially relevant to **Harvest Now, Decrypt Later (HNDL)** scenarios.

> The numerical score is a project-defined prioritization heuristic, not an official NIST security rating or certification.

Output:

```text
output/risk_report.json
```

---

### 03 — Role-Aware Migration Planning

Risk alone does not tell an engineer what to do.

QuantumShield maps findings to migration guidance using:

- algorithm
- detected context
- inferred cryptographic role
- risk
- confidence

Recommendations can include:

```text
Priority
Target
Migration type
Role
Confidence
Rationale
Recommended actions
Role evidence
```

Example:

```text
RSA-2048
auth.py:4

Priority:   PLANNED
Role:       ambiguous_public_key
Confidence: MEDIUM

Target:
Role-dependent PQC / hybrid transition
```

When the cryptographic role is ambiguous, QuantumShield exposes that uncertainty instead of pretending to know.

Output:

```text
output/migration_plan.json
```

---

### 04 — Migration Roadmap

Recommendations are organized into:

```text
DISCOVER
   |
PREPARE
   |
TRANSITION
   |
RETIRE
   |
CONTINUOUS AGILITY
```

This turns a list of crypto findings into an engineering migration narrative.

---

### 05 — Security Dashboard

Feature 04 provides a Streamlit visualization layer over:

```text
inventory.json
risk_report.json
migration_plan.json
```

The dashboard includes:

- executive PQC readiness overview
- crypto inventory
- risk distribution
- highest-risk assets
- migration priorities
- detailed recommendations
- migration roadmap

The dashboard is intentionally **read-only** with respect to the analysis pipeline. It does not rescan source code or recalculate risk.

---

# Architecture

```text
┌────────────────────┐
│    Target Project  │
└─────────┬──────────┘
          |
          v
┌────────────────────┐
│ Feature 01         │
│ Crypto Discovery   │
└─────────┬──────────┘
          |
          v
┌────────────────────┐
│ inventory.json     │
└─────────┬──────────┘
          |
          v
┌────────────────────┐
│ Feature 02         │
│ Risk Assessment    │
└─────────┬──────────┘
          |
          v
┌────────────────────┐
│ risk_report.json   │
└─────────┬──────────┘
          |
          v
┌────────────────────┐
│ Feature 03         │
│ Migration Planner  │
└─────────┬──────────┘
          |
          v
┌────────────────────┐
│ migration_plan.json│
└─────────┬──────────┘
          |
          v
┌────────────────────┐
│ Feature 04         │
│ Streamlit Dashboard│
└────────────────────┘
```

### Separation of concerns

- **Discovery** finds cryptography.
- **Risk** explains priority.
- **Migration** explains action.
- **Dashboard** explains the complete story.

The dashboard does not become a second analysis engine.

---

# Project Structure

```text
QuantumShield/
├── pqcscan.py
├── scanner/
├── risk/
├── migration/
├── dashboard/
│   ├── app.py
│   └── data.py
├── sample-project/
├── output/
│   ├── inventory.json
│   ├── risk_report.json
│   └── migration_plan.json
├── tests/
└── requirements-feature04.txt
```

---

# Quick Start

## Create a virtual environment

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
```

## Install dashboard dependencies

```bash
pip install -r requirements-feature04.txt
```

## Run discovery

```bash
python pqcscan.py ./sample-project
```

Generate inventory:

```bash
python pqcscan.py ./sample-project --json output/inventory.json
```

Then run the existing Feature 02 and Feature 03 workflows to produce:

```text
output/risk_report.json
output/migration_plan.json
```

## Launch the dashboard

```bash
streamlit run dashboard/app.py
```

---

# Testing

Run the complete suite:

```bash
python -m unittest discover -s tests -v
```

Current project status:

```text
Feature 01     ✓
Feature 02     ✓
Feature 03     ✓
Feature 04     ✓

38 tests passing
Streamlit startup verified
```

---

# Current Sample Result

The current sample project produces:

```text
Crypto assets:       19
Quantum-safe:        11
Classical:            8

PQC readiness:       87 / 100
Readiness label:     PQC_READY
```

Risk distribution:

```text
CRITICAL    0
HIGH        0
MEDIUM      6
LOW        13
```

Migration distribution:

```text
IMMEDIATE   0
HIGH        0
PLANNED     6
LOW        13
```

Representative recommendation:

```text
Algorithm:       RSA-2048
Location:        auth.py:4
Risk score:      24/100
Priority:        PLANNED
Role:            ambiguous_public_key
Confidence:      MEDIUM

Target:
Role-dependent PQC / hybrid transition
```

These values are generated from the current artifacts; they are not hardcoded into the dashboard.

---

# Demo Story

The strongest presentation flow is:

```text
1. DISCOVER
   What cryptography exists?

        ↓

2. ASSESS
   Which assets matter and why?

        ↓

3. PRIORITIZE
   What should we migrate first?

        ↓

4. ACT
   What should engineers do next?

        ↓

5. ROADMAP
   How do we move toward continuous crypto agility?
```

The product story in one sentence:

> **QuantumShield doesn't stop at finding vulnerable cryptography — it connects discovery to risk, risk to prioritization, and prioritization to an actionable migration plan.**

---

# Design Principles

### Explainability over black-box scoring

Every risk score should be traceable to explicit factors.

### Deterministic recommendations

The same inputs should produce the same recommendation.

### Role awareness

The same algorithm can serve different cryptographic roles, so migration guidance should account for context.

### Honest uncertainty

If context is insufficient, QuantumShield exposes uncertainty.

### Separation of concerns

The scanner, risk engine, migration planner and dashboard have distinct responsibilities.

### Developer-first output

The goal is not just to report a vulnerability. The goal is to tell an engineer what to investigate and migrate next.

---

# Limitations

QuantumShield is a **prioritization and migration-planning tool**, not a formal security certification system.

### Discovery

- Detection is heuristic rather than compiler-grade semantic analysis.
- Generic pattern matching can produce false positives.
- The current scanner focuses on source/configuration text.
- Binaries, live TLS endpoints, dependency graphs and runtime behavior are outside the current discovery boundary.

### Risk

- Sensitivity, lifetime and exposure may use deterministic defaults when context is insufficient.
- The score is a project-defined heuristic.
- It is not an official NIST rating or certification.

### Migration

- Cryptographic role inference is heuristic.
- Protocol and interoperability requirements require engineering validation.
- Certificate and key-lifecycle constraints are not fully modeled.
- Recommendations do not automatically modify production code.
- Quantum cryptographic algorithms are not implemented or deployed by the tool.

### Dashboard

- Feature 04 is a visualization layer.
- It does not independently scan source code.
- It does not recalculate risk.
- It does not generate new migration recommendations.

---

# Future Roadmap

Potential extensions:

```text
Feature 05
Deployment / TLS exposure analysis
        |
        v
Feature 06
CBOM / SARIF export
        |
        v
Feature 07
CI/CD integration
```

Other possible improvements:

- richer cryptographic role inference
- configurable sensitivity/lifetime/exposure
- protocol-aware recommendations
- certificate and key-lifecycle analysis
- historical migration-plan comparison
- broader language support
- deeper hybrid migration guidance

---

# Responsible Interpretation

QuantumShield's recommendations are **engineering planning guidance**.

Before production migration, validate:

- cryptographic role
- protocol dependencies
- certificate compatibility
- key lifecycle
- interoperability
- performance
- deployment topology
- data retention requirements

The tool helps teams decide **where to investigate and migrate first**. It does not replace security engineering review.

---

# Presentation Cheat Sheet

### Problem

> Quantum migration is not just about finding RSA. Teams need to know where crypto exists, which assets matter, and what to migrate first.

### Solution

> QuantumShield discovers crypto, quantifies quantum/HNDL risk, generates role-aware migration recommendations, and presents the result in one dashboard.

### Differentiator

> We don't stop at detection. We connect **discovery → risk → prioritization → action**.

### Technical principle

> The core analysis is deterministic and explainable rather than dependent on an opaque LLM score.

### Closing

> **Discover. Assess. Prioritize. Migrate.**

---

# License

Add the project's chosen license before public release.

---

## QuantumShield

**Discover. Assess. Prioritize. Migrate.**

A hackathon prototype exploring practical post-quantum cryptography readiness and migration planning.
