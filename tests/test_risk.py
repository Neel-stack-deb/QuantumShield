import json
import tempfile
import unittest
from pathlib import Path

from risk.analyzer import analyze_inventory, load_inventory
from risk.classifier import classify_algorithm, infer_exposure, infer_lifetime, infer_sensitivity
from risk.scoring import calculate_risk_score, readiness_score, severity_for_score


class TestAlgorithmClassification(unittest.TestCase):
    def test_quantum_vulnerable_public_key(self):
        self.assertEqual(classify_algorithm("RSA-2048").risk, 5)
        self.assertFalse(classify_algorithm("ECDSA-P256").quantum_safe)
        self.assertFalse(classify_algorithm("X25519").quantum_safe)

    def test_symmetric_and_pqc(self):
        self.assertEqual(classify_algorithm("AES-256").risk, 1)
        self.assertTrue(classify_algorithm("ML-KEM-768").quantum_safe)
        self.assertTrue(classify_algorithm("ML-DSA").quantum_safe)


class TestContextInference(unittest.TestCase):
    def test_sensitivity_default_and_keyword(self):
        self.assertEqual(infer_sensitivity({"file": "x.py", "context": "value"}).value, 3)
        self.assertEqual(infer_sensitivity({"file": "payment_api.py", "context": "customer payment"}).value, 4)

    def test_lifetime_default_and_long_retention(self):
        self.assertEqual(infer_lifetime({"file": "x.py", "context": "value"}).value, 3)
        self.assertEqual(infer_lifetime({"file": "backup_archive.py", "context": "archive backup"}).value, 5)

    def test_exposure_default_and_public(self):
        self.assertEqual(infer_exposure({"file": "x.py", "context": "value"}).value, 2)
        self.assertEqual(infer_exposure({"file": "public_api.py", "context": "https endpoint"}).value, 3)


class TestScoring(unittest.TestCase):
    def test_maximum_score(self):
        self.assertEqual(calculate_risk_score(5, 5, 5, 3), 100)

    def test_severity_boundaries(self):
        self.assertEqual(severity_for_score(20), "LOW")
        self.assertEqual(severity_for_score(21), "MEDIUM")
        self.assertEqual(severity_for_score(40), "MEDIUM")
        self.assertEqual(severity_for_score(41), "HIGH")
        self.assertEqual(severity_for_score(70), "HIGH")
        self.assertEqual(severity_for_score(71), "CRITICAL")
        self.assertEqual(severity_for_score(100), "CRITICAL")

    def test_empty_readiness(self):
        self.assertEqual(readiness_score([]), 100)


class TestIntegration(unittest.TestCase):
    def test_inventory_enrichment_preserves_feature01_fields(self):
        finding = {
            "algorithm": "RSA-2048",
            "category": "asymmetric",
            "file": "auth/payment_api.py",
            "line": 4,
            "context": "secret payment backup https endpoint key = RSA.generate(2048)",
            "detection_method": "ast",
        }
        report = analyze_inventory([finding])
        enriched = report["findings"][0]
        for key, value in finding.items():
            self.assertEqual(enriched[key], value)
        self.assertEqual(enriched["risk_score"], 100)
        self.assertEqual(enriched["severity"], "CRITICAL")
        self.assertFalse(enriched["quantum_safe"])

    def test_load_inventory_contract(self):
        data = [{
            "algorithm": "AES-256", "category": "symmetric", "file": "db.py",
            "line": 2, "context": "AES-256", "detection_method": "regex"
        }]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual(len(load_inventory(path)), 1)


if __name__ == "__main__":
    unittest.main()
