import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from tls.classifier import (
    calculate_days_until_expiry,
    classify_key_algorithm,
    expiry_bucket,
    recommendation_for_status,
)
from tls.models import Endpoint
from tls.scanner import TLSScanner, analyze_certificate, parse_endpoint


class TestEndpointParsing(unittest.TestCase):
    def test_default_port(self):
        self.assertEqual(parse_endpoint("example.com"), Endpoint("example.com", 443))

    def test_explicit_443(self):
        self.assertEqual(parse_endpoint("example.com:443"), Endpoint("example.com", 443))

    def test_custom_port(self):
        self.assertEqual(parse_endpoint("example.com:8443"), Endpoint("example.com", 8443))

    def test_https_url(self):
        self.assertEqual(parse_endpoint("https://example.com:8443"), Endpoint("example.com", 8443))

    def test_reject_bad_port(self):
        with self.assertRaises(ValueError):
            parse_endpoint("example.com:notaport")

    def test_reject_wrong_scheme(self):
        with self.assertRaises(ValueError):
            parse_endpoint("http://example.com")


class TestClassification(unittest.TestCase):
    def test_rsa_is_classical(self):
        status, _ = classify_key_algorithm("RSA")
        self.assertEqual(status, "CLASSICAL")

    def test_ec_is_classical(self):
        status, _ = classify_key_algorithm("EC")
        self.assertEqual(status, "CLASSICAL")

    def test_unknown(self):
        status, _ = classify_key_algorithm("FutureCryptoKey")
        self.assertEqual(status, "UNKNOWN")

    def test_pqc_registry(self):
        status, _ = classify_key_algorithm("ML-KEM")
        self.assertEqual(status, "QUANTUM_SAFE")


class TestExpiry(unittest.TestCase):
    def test_expired(self):
        now = datetime(2026, 8, 8, tzinfo=timezone.utc)
        expiry = now - timedelta(days=1)
        self.assertEqual(calculate_days_until_expiry(expiry, now), -1)
        self.assertEqual(expiry_bucket(-1), "EXPIRED")

    def test_under_30_days(self):
        self.assertEqual(expiry_bucket(29), "<30_DAYS")

    def test_365_days(self):
        self.assertEqual(expiry_bucket(365), "181_365_DAYS")

    def test_over_365_days(self):
        self.assertEqual(expiry_bucket(366), ">365_DAYS")


class TestRecommendations(unittest.TestCase):
    def test_rsa_recommendation(self):
        target, _, status = recommendation_for_status("CLASSICAL")
        self.assertEqual(target, "Plan PQC / hybrid TLS transition")
        self.assertEqual(status, "MIGRATION_PLANNED")

    def test_ec_recommendation(self):
        target, _, status = recommendation_for_status("CLASSICAL")
        self.assertEqual(target, "Plan PQC / hybrid TLS transition")
        self.assertEqual(status, "MIGRATION_PLANNED")

    def test_unknown_recommendation(self):
        target, _, status = recommendation_for_status("UNKNOWN")
        self.assertEqual(target, "Manual review")
        self.assertEqual(status, "MANUAL_REVIEW")

    def test_pqc_recommendation(self):
        target, _, status = recommendation_for_status("QUANTUM_SAFE")
        self.assertEqual(target, "Maintain / monitor")
        self.assertEqual(status, "MONITOR")


class TestCertificateAnalysis(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "example.com")]
        )
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(cls.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=300))
            .sign(cls.key, hashes.SHA256())
        )
        cls.cert_der = cert.public_bytes(serialization.Encoding.DER)

    def test_extracts_rsa_metadata(self):
        result = analyze_certificate(
            self.cert_der,
            now=datetime.now(timezone.utc),
        )
        self.assertEqual(result["certificate"]["public_key_algorithm"], "RSA")
        self.assertEqual(result["certificate"]["public_key_size"], 2048)
        self.assertEqual(result["quantum"]["status"], "CLASSICAL")
        self.assertEqual(result["exposure"]["status"], "INTERNET_FACING")
        self.assertEqual(
            result["assessment"]["status"],
            "MIGRATION_PLANNED",
        )


class TestTLSScannerOffline(unittest.TestCase):
    def test_timeout_is_reported_without_traceback(self):
        scanner = TLSScanner(timeout=1)

        import socket
        with patch("tls.scanner.socket.create_connection", side_effect=socket.timeout()):
            result = scanner.scan("example.com")

        self.assertFalse(result.connection["success"])
        self.assertEqual(result.connection["error_type"], "timeout")


if __name__ == "__main__":
    unittest.main()
