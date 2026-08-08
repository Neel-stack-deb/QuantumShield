import unittest

from simulator.engine import simulate_migration, simulate_from_report


def finding(
    algorithm="RSA-2048",
    role_context="key exchange API",
    risk_score=93,
    severity="CRITICAL",
    algorithm_risk=5,
):
    return {
        "algorithm": algorithm,
        "category": "asymmetric",
        "file": "auth.py",
        "line": 42,
        "context": role_context,
        "risk_score": risk_score,
        "severity": severity,
        "algorithm_risk": algorithm_risk,
        "sensitivity": 5,
        "lifetime": 5,
        "exposure": 3,
    }


class TestMigrationSimulator(unittest.TestCase):
    def test_rsa_key_exchange_to_ml_kem(self):
        result = simulate_migration(
            finding(),
            "ML-KEM-768",
        )

        self.assertEqual(result["asset"]["role"], "key_establishment")
        self.assertEqual(result["proposed"]["algorithm"], "ML-KEM")
        self.assertEqual(result["current"]["risk_score"], 93)
        self.assertEqual(result["proposed"]["risk_score"], 20)
        self.assertEqual(result["impact"]["risk_reduction_points"], 73)
        self.assertEqual(result["impact"]["severity_change"], "IMPROVED")

    def test_ecdsa_signature_to_ml_dsa(self):
        result = simulate_migration(
            finding(
                algorithm="ECDSA-P256",
                role_context="JWT signing signature",
                risk_score=93,
            ),
            "ML-DSA",
        )

        self.assertEqual(result["asset"]["role"], "signature")
        self.assertEqual(result["proposed"]["algorithm"], "ML-DSA")
        self.assertEqual(result["proposed"]["risk_score"], 20)

    def test_invalid_role_target_is_rejected(self):
        with self.assertRaises(ValueError):
            simulate_migration(
                finding(role_context="JWT signature"),
                "ML-KEM-768",
            )

    def test_context_factors_are_preserved(self):
        result = simulate_migration(
            finding(),
            "ML-KEM-768",
        )

        self.assertEqual(
            result["explanation"]["preserved_factors"],
            {
                "sensitivity": 5,
                "lifetime": 5,
                "exposure": 3,
            },
        )

    def test_zero_score_does_not_divide_by_zero(self):
        result = simulate_migration(
            finding(
                algorithm="ML-KEM-768",
                role_context="key exchange",
                risk_score=0,
                severity="LOW",
                algorithm_risk=1,
            ),
            "X25519 + ML-KEM",
        )

        self.assertEqual(result["impact"]["risk_reduction_percent"], 0)

    def test_report_wrapper(self):
        report = {"findings": [finding()]}
        result = simulate_from_report(report, 0, "ML-KEM-768")

        self.assertEqual(
            result["metadata"]["feature"],
            "migration-what-if-simulator",
        )
        self.assertEqual(
            result["simulation"]["proposed"]["algorithm"],
            "ML-KEM",
        )


if __name__ == "__main__":
    unittest.main()
