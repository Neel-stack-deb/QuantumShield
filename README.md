# PQC Crypto Discovery Scanner — Feature 01

A small, deterministic hackathon scanner that recursively discovers common classical, symmetric, hash, PQC, and hybrid cryptographic indicators in source/config files.

## Usage

```bash
python pqcscan.py ./sample-project
python pqcscan.py ./sample-project --json output/inventory.json
```

## Scope

Feature 01 only: crypto discovery and structured inventory. Risk scoring, HNDL analysis, migration recommendations, dashboards, TLS scanning, CBOM, SARIF, and CI/CD are intentionally deferred.

## Architecture

- `pqcscan.py` — CLI and presentation
- `scanner/models.py` — stable finding schema
- `scanner/detectors.py` — centralized regex rules + lightweight Python AST detection
- `scanner/scanner.py` — recursive file traversal and inventory generation
- `sample-project/` — deterministic demo repository
- `tests/` — high-value scanner tests

## Finding schema

```json
{
  "algorithm": "RSA-2048",
  "category": "asymmetric",
  "file": "auth.py",
  "line": 4,
  "context": "key = RSA.generate(2048)",
  "detection_method": "ast"
}
```

The schema intentionally has no risk score, sensitivity, lifetime, exposure, severity, or recommendation fields yet. Feature 02 should enrich these findings rather than rescan source code.
