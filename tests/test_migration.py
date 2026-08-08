import json
import tempfile
import unittest
from pathlib import Path

from migration.planner import build_migration_plan, load_risk_report, write_migration_plan
from migration.recommender import infer_role, priority_for_score, recommend_finding
from migration.registry import get_recommendation_profile, normalize_algorithm


def finding(algorithm, context, risk_score=50, category="asymmetric", file="app.py", line=1, quantum_safe=False):
    return {
        "algorithm": algorithm,
        "category": category,
        "file": file,
        "line": line,
        "context": context,
        "detection_method": "regex",
        "quantum_safe": quantum_safe,
        "algorithm_risk": 5,
        "sensitivity": 3,
        "lifetime": 3,
        "exposure": 2,
        "risk_score": risk_score,
        "severity": "MEDIUM",
    }


class TestRegistry(unittest.TestCase):
    def test_algorithm_normalization(self):
        self.assertEqual(normalize_algorithm("Kyber768"), "ML-KEM")
        self.assertEqual(normalize_algorithm("Dilithium3"), "ML-DSA")
        self.assertEqual(normalize_algorithm("SPHINCS+"), "SLH-DSA")
        self.assertEqual(normalize_algorithm("X25519 + Kyber768"), "X25519 + ML-KEM")

    def test_required_mappings(self):
        self.assertEqual(get_recommendation_profile("RSA-2048").migration_type, "PQC_TRANSITION")
        self.assertEqual(get_recommendation_profile("ECDSA-P256").primary_target, "ML-DSA / SLH-DSA signature migration")
        self.assertEqual(get_recommendation_profile("ECDH").primary_target, "ML-KEM / hybrid key establishment")
        self.assertEqual(get_recommendation_profile("SHA-1").migration_type, "HASH_MIGRATION")
        self.assertEqual(get_recommendation_profile("MD5").migration_type, "HASH_MIGRATION")
        self.assertEqual(get_recommendation_profile("AES-128").primary_target, "AES-256")
        self.assertEqual(get_recommendation_profile("ML-KEM").migration_type, "MAINTAIN")
        self.assertEqual(get_recommendation_profile("ML-DSA").migration_type, "MAINTAIN")
        self.assertEqual(get_recommendation_profile("X25519 + ML-KEM").migration_type, "HYBRID_MAINTAIN")


class TestRoleInference(unittest.TestCase):
    def test_key_exchange(self):
        role = infer_role(finding("ECDH", "perform key exchange with server"))
        self.assertEqual(role.role, "key_establishment")
        self.assertEqual(role.confidence, "HIGH")

    def test_signature(self):
        role = infer_role(finding("ECDSA-P256", "sign JWT token"))
        self.assertEqual(role.role, "signature")
        self.assertEqual(role.confidence, "HIGH")

    def test_encrypt(self):
        role = infer_role(finding("RSA-2048", "encrypt payload"))
        self.assertEqual(role.role, "encryption")

    def test_ambiguous_rsa(self):
        role = infer_role(finding("RSA-2048", "key = RSA.generate(2048)", file="auth.py"))
        self.assertEqual(role.role, "ambiguous_public_key")
        self.assertEqual(role.confidence, "MEDIUM")


class TestPriority(unittest.TestCase):
    def test_exact_boundaries(self):
        self.assertEqual(priority_for_score(100), "IMMEDIATE")
        self.assertEqual(priority_for_score(71), "IMMEDIATE")
        self.assertEqual(priority_for_score(70), "HIGH")
        self.assertEqual(priority_for_score(41), "HIGH")
        self.assertEqual(priority_for_score(40), "PLANNED")
        self.assertEqual(priority_for_score(21), "PLANNED")
        self.assertEqual(priority_for_score(20), "LOW")
        self.assertEqual(priority_for_score(0), "LOW")


class TestRecommendations(unittest.TestCase):
    def test_preserves_feature_02_fields(self):
        original = finding("RSA-2048", "key = RSA.generate(2048)", risk_score=24)
        enriched = recommend_finding(original)
        for key, value in original.items():
            self.assertEqual(enriched[key], value)
        self.assertIn("recommendation", enriched)
        self.assertEqual(enriched["recommendation"]["priority"], "PLANNED")

    def test_pqc_and_hybrid_handling(self):
        pqc = recommend_finding(finding("ML-KEM", "KEM = ML-KEM", risk_score=10, quantum_safe=True))
        self.assertEqual(pqc["recommendation"]["migration_type"], "MAINTAIN")
        hybrid = recommend_finding(finding("X25519 + ML-KEM", "KEX = X25519 + ML-KEM", risk_score=10, quantum_safe=True))
        self.assertEqual(hybrid["recommendation"]["migration_type"], "HYBRID_MAINTAIN")

    def test_role_aware_targets(self):
        kex = recommend_finding(finding("RSA-2048", "key exchange with peer", risk_score=80))
        sig = recommend_finding(finding("RSA-2048", "sign JWT token", risk_score=80))
        self.assertIn("ML-KEM", kex["recommendation"]["target"])
        self.assertIn("ML-DSA", sig["recommendation"]["target"])

    def test_confidence(self):
        high = recommend_finding(finding("ECDH", "key exchange", risk_score=80))
        medium = recommend_finding(finding("RSA-2048", "RSA.generate(2048)", risk_score=50, file="auth.py"))
        low = recommend_finding(finding("RSA-2048", "RSA configuration", risk_score=50, file="config.txt"))
        self.assertEqual(high["recommendation"]["confidence"], "HIGH")
        self.assertEqual(medium["recommendation"]["confidence"], "MEDIUM")
        # Generic configuration has no reliable role evidence.
        self.assertEqual(low["recommendation"]["confidence"], "LOW")


class TestPlanner(unittest.TestCase):
    def test_summary_ranking_and_roadmap(self):
        report = {
            "metadata": {"feature": "quantum-risk-assessment", "version": "1.0"},
            "summary": {"total_findings": 3},
            "findings": [
                finding("RSA-2048", "key exchange", risk_score=75, file="z.py", line=4),
                finding("SHA-1", "legacy digest", risk_score=61, category="hash", file="a.py", line=2),
                finding("AES-256", "database encryption", risk_score=12, category="symmetric", file="b.py", line=1, quantum_safe=True),
            ],
        }
        plan = build_migration_plan(report, "output/risk_report.json")
        self.assertEqual(plan["summary"]["total_findings"], 3)
        self.assertEqual(plan["summary"]["immediate"], 1)
        self.assertEqual(plan["summary"]["high"], 1)
        self.assertEqual(plan["summary"]["low"], 1)
        self.assertEqual(plan["summary"]["recommendations_generated"], 3)
        self.assertEqual(plan["findings"][0]["algorithm"], "RSA-2048")
        self.assertEqual(len(plan["roadmap"]["phases"]), 5)

    def test_json_round_trip(self):
        report = {"findings": [finding("ML-KEM", "KEM", risk_score=1, quantum_safe=True)]}
        plan = build_migration_plan(report)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "risk.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            loaded = load_risk_report(path)
            self.assertEqual(len(loaded["findings"]), 1)
            output = Path(tmp) / "migration.json"
            write_migration_plan(plan, output)
            data = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(data["summary"]["recommendations_generated"], 1)


if __name__ == "__main__":
    unittest.main()
