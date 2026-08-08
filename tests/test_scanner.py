import tempfile
import unittest
from pathlib import Path

from scanner.detectors import detect_line
from scanner.scanner import CryptoScanner


def algorithms(findings):
    return {finding.algorithm for finding in findings}


class ScannerTests(unittest.TestCase):
    def test_rsa_2048(self):
        findings = detect_line("key = RSA.generate(2048)", 1, "auth.py")
        self.assertIn("RSA-2048", algorithms(findings))

    def test_sha1(self):
        findings = detect_line("digest = hashlib.sha1(data)", 1, "legacy.py")
        self.assertIn("SHA-1", algorithms(findings))

    def test_ecdsa_p256(self):
        findings = detect_line("signer = ec.ECDSA(P-256)", 1, "jwt.py")
        self.assertIn("ECDSA-P256", algorithms(findings))

    def test_ecdsa_secp256r1_normalizes_to_p256(self):
        findings = detect_line("signer = ec.ECDSA(ec.SECP256R1())", 1, "jwt.py")
        self.assertIn("ECDSA-P256", algorithms(findings))

    def test_pqc(self):
        findings = detect_line("kem = ML-KEM", 1, "pqc.py")
        self.assertIn("ML-KEM", algorithms(findings))

    def test_recursive_scan_and_ignored_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            nested = root / "nested"
            ignored = root / "node_modules" / "fake"
            nested.mkdir(parents=True)
            ignored.mkdir(parents=True)
            (nested / "service.go").write_text('const key = "RSA-3072"\n', encoding="utf-8")
            (ignored / "bad.js").write_text('const key = "RSA-4096"\n', encoding="utf-8")

            files_scanned, findings = CryptoScanner().scan(root)

            self.assertEqual(files_scanned, 1)
            self.assertIn("RSA-3072", algorithms(findings))
            self.assertNotIn("RSA-4096", algorithms(findings))

    def test_scan_root_named_target_is_not_ignored(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "target"
            root.mkdir(parents=True)
            (root / "auth.py").write_text('const key = "RSA-2048"\n', encoding="utf-8")

            files_scanned, findings = CryptoScanner().scan(root)

            self.assertEqual(files_scanned, 1)
            self.assertIn("RSA-2048", algorithms(findings))

    def test_nested_target_directory_is_ignored(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            nested_target = root / "nested" / "target"
            nested_target.mkdir(parents=True)
            (nested_target / "service.py").write_text('const key = "RSA-3072"\n', encoding="utf-8")

            files_scanned, findings = CryptoScanner().scan(root)

            self.assertEqual(files_scanned, 0)
            self.assertEqual(findings, [])

    def test_scan_root_named_build_is_not_ignored(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "build"
            root.mkdir(parents=True)
            (root / "legacy.py").write_text('const key = "RSA-1024"\n', encoding="utf-8")

            files_scanned, findings = CryptoScanner().scan(root)

            self.assertEqual(files_scanned, 1)
            self.assertIn("RSA-1024", algorithms(findings))

    def test_nested_build_directory_is_ignored(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            nested_build = root / "nested" / "build"
            nested_build.mkdir(parents=True)
            (nested_build / "artifact.py").write_text('const key = "RSA-4096"\n', encoding="utf-8")

            files_scanned, findings = CryptoScanner().scan(root)

            self.assertEqual(files_scanned, 0)
            self.assertEqual(findings, [])

    def test_duplicate_prevention(self):
        findings = detect_line("cipher = AES-256-GCM  # AES-256", 1, "db.py")
        self.assertEqual([f.algorithm for f in findings].count("AES-256"), 1)

    def test_hybrid_indicator(self):
        findings = detect_line('KEX = "X25519 + ML-KEM"', 1, "hybrid.py")
        self.assertEqual(algorithms(findings), {"X25519 + ML-KEM"})


if __name__ == "__main__":
    unittest.main()
