import json
import tempfile
import unittest
from pathlib import Path

from dashboard.data import (
    finding_location,
    inventory_findings,
    load_json,
    migration_findings,
    metric_counts,
    priority_of,
    quantum_safe_of,
    risk_distribution,
    risk_findings,
    top_risks,
)


class TestDashboardData(unittest.TestCase):
    def setUp(self):
        self.inventory = {
            "findings": [
                {
                    "algorithm": "RSA-2048",
                    "category": "asymmetric",
                    "file": "auth.py",
                    "line": 4,
                    "context": "key = RSA.generate(2048)",
                    "detection_method": "ast",
                },
                {
                    "algorithm": "ML-KEM-768",
                    "category": "pqc",
                    "file": "pqc.py",
                    "line": 8,
                    "context": "ML-KEM",
                    "detection_method": "regex",
                },
            ]
        }
        self.risk = {
            "readiness": {"score": 87, "label": "PQC_READY"},
            "findings": [
                {
                    "algorithm": "RSA-2048",
                    "file": "auth.py",
                    "line": 4,
                    "risk_score": 24,
                    "severity": "MEDIUM",
                    "quantum_safe": False,
                },
                {
                    "algorithm": "ML-KEM-768",
                    "file": "pqc.py",
                    "line": 8,
                    "risk_score": 0,
                    "severity": "LOW",
                    "quantum_safe": True,
                },
                {
                    "algorithm": "ECDSA-P256",
                    "file": "jwt.py",
                    "line": 12,
                    "risk_score": 55,
                    "severity": "HIGH",
                    "quantum_safe": False,
                },
            ],
        }
        self.migration = {
            "summary": {
                "total_findings": 3,
                "immediate": 0,
                "high": 1,
                "planned": 1,
                "low": 1,
            },
            "findings": [
                {
                    "algorithm": "ECDSA-P256",
                    "file": "jwt.py",
                    "line": 12,
                    "risk_score": 55,
                    "priority": "HIGH",
                    "role": "signature",
                    "target": "ML-DSA / SLH-DSA",
                    "confidence": "HIGH",
                    "actions": ["Validate signature interoperability."],
                },
                {
                    "algorithm": "RSA-2048",
                    "file": "auth.py",
                    "line": 4,
                    "risk_score": 24,
                    "priority": "PLANNED",
                    "role": "ambiguous_public_key",
                    "target": "Role-dependent PQC / hybrid transition",
                    "confidence": "MEDIUM",
                    "actions": ["Confirm the asset role."],
                },
                {
                    "algorithm": "ML-KEM-768",
                    "file": "pqc.py",
                    "line": 8,
                    "risk_score": 0,
                    "priority": "LOW",
                    "role": "key_establishment",
                    "target": "Maintain / monitor",
                    "confidence": "HIGH",
                    "actions": [],
                },
            ],
            "roadmap": {
                "phases": [
                    {"name": "DISCOVER", "description": "Validate assets.", "actions": []},
                    {"name": "PREPARE", "description": "Introduce agility.", "actions": []},
                ]
            },
        }

    def test_load_json_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "artifact.json"
            path.write_text(json.dumps(self.inventory), encoding="utf-8")
            self.assertEqual(load_json(path), self.inventory)

    def test_extract_findings_without_recomputation(self):
        self.assertEqual(len(inventory_findings(self.inventory)), 2)
        self.assertEqual(len(risk_findings(self.risk)), 3)
        self.assertEqual(len(migration_findings(self.migration)), 3)

    def test_location(self):
        finding = self.inventory["findings"][0]
        self.assertEqual(finding_location(finding), "auth.py:4")

    def test_metric_counts(self):
        counts = metric_counts(
            inventory_findings(self.inventory),
            risk_findings(self.risk),
            migration_findings(self.migration),
        )
        self.assertEqual(counts["total"], 2)
        self.assertEqual(counts["quantum_safe"], 1)
        self.assertEqual(counts["classical_vulnerable"], 2)
        self.assertEqual(counts["critical"], 0)
        self.assertEqual(counts["high"], 1)
        self.assertEqual(counts["migration_high"], 1)
        self.assertEqual(counts["migration_planned"], 1)

    def test_risk_distribution(self):
        distribution = risk_distribution(risk_findings(self.risk))
        self.assertEqual(
            distribution,
            [
                {"severity": "HIGH", "count": 1},
                {"severity": "MEDIUM", "count": 1},
                {"severity": "LOW", "count": 1},
            ],
        )

    def test_top_risks(self):
        top = top_risks(risk_findings(self.risk), limit=2)
        self.assertEqual(top[0]["algorithm"], "ECDSA-P256")
        self.assertEqual(top[1]["algorithm"], "RSA-2048")

    def test_boolean_and_priority_helpers(self):
        self.assertFalse(quantum_safe_of(self.risk["findings"][0]))
        self.assertTrue(quantum_safe_of(self.risk["findings"][1]))
        self.assertEqual(priority_of(self.migration["findings"][0]), "HIGH")


if __name__ == "__main__":
    unittest.main()
