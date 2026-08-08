import json
import tempfile
import unittest
from pathlib import Path

from exporter.cbom import build_cbom
from exporter.sarif import build_sarif


class TestCBOM(unittest.TestCase):
    def setUp(self):
        self.inventory = {
            "target": "./sample-project",
            "files_scanned": 8,
            "findings": [
                {
                    "algorithm": "RSA-2048",
                    "category": "asymmetric",
                    "file": "auth.py",
                    "line": 4,
                    "context": "RSA.generate(2048)",
                    "detection_method": "ast",
                },
                {
                    "algorithm": "ML-KEM-768",
                    "category": "pqc",
                    "file": "pqc.py",
                    "line": 10,
                    "context": "ML-KEM-768",
                    "detection_method": "regex",
                },
            ],
        }

        self.risk = {
            "findings": [
                {
                    **self.inventory["findings"][0],
                    "quantum_safe": False,
                    "algorithm_risk": 5,
                    "sensitivity": 5,
                    "lifetime": 5,
                    "exposure": 3,
                    "risk_score": 93,
                    "severity": "CRITICAL",
                }
            ]
        }

        self.tls = {
            "findings": [
                {
                    "endpoint": {"host": "example.com", "port": 443},
                    "connection": {"success": True, "tls_version": "TLSv1.3"},
                    "certificate": {
                        "subject": "commonName=example.com",
                        "issuer": "Example CA",
                        "serial_number": "123",
                        "not_before": "2026-01-01T00:00:00+00:00",
                        "not_after": "2026-10-27T22:17:21+00:00",
                        "public_key_algorithm": "EC",
                        "public_key_size": 256,
                        "signature_algorithm": "ecdsa-with-SHA256",
                    },
                    "quantum": {"status": "CLASSICAL"},
                    "exposure": {"status": "INTERNET_FACING"},
                    "assessment": {"hndl_relevance": "ELEVATED"},
                }
            ]
        }

    def test_cyclonedx_header(self):
        cbom = build_cbom(self.inventory, self.risk, {}, self.tls)
        self.assertEqual(cbom["bomFormat"], "CycloneDX")
        self.assertEqual(cbom["specVersion"], "1.7")
        self.assertTrue(cbom["serialNumber"].startswith("urn:uuid:"))

    def test_algorithm_and_certificate_assets(self):
        cbom = build_cbom(self.inventory, self.risk, {}, self.tls)
        self.assertEqual(len(cbom["components"]), 2)

        algorithm_assets = [
            item for item in cbom["components"]
            if item["cryptoProperties"]["assetType"] == "algorithm"
        ]
        certificate_assets = [
            item for item in cbom["components"]
            if item["cryptoProperties"]["assetType"] == "certificate"
        ]

        self.assertEqual(len(algorithm_assets), 1)
        self.assertEqual(len(certificate_assets), 1)

    def test_risk_properties_are_preserved(self):
        cbom = build_cbom(self.inventory, self.risk, {}, {})
        props = {
            item["name"]: item["value"]
            for item in cbom["components"][0]["properties"]
        }
        self.assertEqual(props["quantumshield:risk_score"], "93")
        self.assertEqual(props["quantumshield:severity"], "CRITICAL")


class TestSARIF(unittest.TestCase):
    def setUp(self):
        self.inventory = {
            "findings": [
                {
                    "algorithm": "RSA-2048",
                    "category": "asymmetric",
                    "file": "auth.py",
                    "line": 4,
                    "context": "RSA.generate(2048)",
                }
            ]
        }

        self.risk = {
            "findings": [
                {
                    **self.inventory["findings"][0],
                    "risk_score": 93,
                    "severity": "CRITICAL",
                    "quantum_safe": False,
                }
            ]
        }

        self.tls = {
            "findings": [
                {
                    "endpoint": {"host": "example.com", "port": 443},
                    "connection": {"success": True, "tls_version": "TLSv1.3"},
                    "certificate": {
                        "public_key_algorithm": "EC",
                        "public_key_size": 256,
                    },
                    "quantum": {"status": "CLASSICAL"},
                    "assessment": {"hndl_relevance": "ELEVATED"},
                    "recommendation": {
                        "target": "Plan PQC / hybrid TLS transition"
                    },
                }
            ]
        }

    def test_sarif_header(self):
        sarif = build_sarif(self.inventory, self.risk, self.tls)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)

    def test_results_and_rules(self):
        sarif = build_sarif(self.inventory, self.risk, self.tls)
        run = sarif["runs"][0]
        self.assertEqual(len(run["results"]), 2)
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 2)

    def test_risk_location(self):
        sarif = build_sarif(self.inventory, self.risk, {})
        result = sarif["runs"][0]["results"][0]
        self.assertEqual(result["level"], "error")
        self.assertEqual(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "auth.py",
        )
        self.assertEqual(
            result["locations"][0]["physicalLocation"]["region"]["startLine"],
            4,
        )


if __name__ == "__main__":
    unittest.main()
