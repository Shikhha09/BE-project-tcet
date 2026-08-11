import os
import sys
import unittest
import shutil
import tempfile

# Add parent directory to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from ai_classifier import SensitiveDataClassifier
from sanitizer import SanitizationEngine
from verifier import VerificationModule
from reporter import AuditReporter

class TestDataSanitizationSystem(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.classifier = SensitiveDataClassifier()
        self.verifier = VerificationModule()

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_pii_classification(self):
        """Test AI & NLP Sensitive Data Classifier with PII strings."""
        sensitive_text = """
        Confidential Financial Document
        Aadhaar: 4891 2049 8812
        SSN: 666-42-9102
        Credit Card: 4532 8192 0192 8471
        API Key: AKIAIOSFODNN7EXAMPLE
        """
        scan_res = self.classifier.scan_content(sensitive_text)
        self.assertEqual(scan_res["sensitivity_level"], "High")
        self.assertGreater(scan_res["total_matches"], 3)

    def test_nist_recommendation_logic(self):
        """Test recommendation mapping to NIST SP 800-88 categories."""
        rec_hdd_high = self.classifier.recommend_sanitization_method("High", "HDD")
        self.assertEqual(rec_hdd_high["recommended_method"], "DoD 5220.22-M")
        self.assertEqual(rec_hdd_high["passes"], 3)

        rec_ssd_high = self.classifier.recommend_sanitization_method("High", "SSD")
        self.assertEqual(rec_ssd_high["recommended_method"], "Cryptographic Erase")
        self.assertEqual(rec_ssd_high["nist_category"], "Purge")

        rec_low = self.classifier.recommend_sanitization_method("Low", "USB")
        self.assertEqual(rec_low["recommended_method"], "Zero Fill")
        self.assertEqual(rec_low["nist_category"], "Clear")

    def test_zero_fill_sanitization(self):
        """Test Zero Fill overwriting and SHA-256 hash verification."""
        file_path = os.path.join(self.test_dir, "target_zero.bin")
        with open(file_path, "wb") as f:
            f.write(b"SENSITIVE_DATA_1234" * 100)

        pre_hash = self.verifier.calculate_file_hash(file_path)
        res = SanitizationEngine.zero_fill(file_path)
        self.assertEqual(res["status"], "SUCCESS")

        post_hash = self.verifier.calculate_file_hash(file_path)
        self.assertNotEqual(pre_hash, post_hash)

        # Check hex inspection zero byte percentage
        hex_dump = self.verifier.get_hex_dump(file_path)
        self.assertEqual(hex_dump["zero_byte_percent"], 100.0)

    def test_dod_5220_22_m_sanitization(self):
        """Test DoD 5220.22-M 3-pass overwriting."""
        file_path = os.path.join(self.test_dir, "target_dod.bin")
        with open(file_path, "wb") as f:
            f.write(b"TOP_SECRET_CREDENTIALS" * 50)

        res = SanitizationEngine.dod_5220_22_m(file_path)
        self.assertEqual(res["passes_completed"], 3)

        verif = self.verifier.verify_sanitization(file_path, "PRE_HASH_TEST", 5, "DoD 5220.22-M")
        self.assertTrue(verif["verified"])
        self.assertEqual(verif["data_remanence_percent"], 0.0)

    def test_pdf_report_generation(self):
        """Test Audit Certificate PDF generation with ReportLab."""
        reporter = AuditReporter(log_dir=self.test_dir)
        cert_data = {
            "certificate_id": "NIST-TEST-001",
            "target_name": "test_document.txt",
            "media_type": "HDD",
            "file_size_bytes": 2048,
            "sensitivity_level": "High",
            "sensitivity_score": 85,
            "detected_entities_summary": "Aadhaar Number (1), Credit Card (1)",
            "ai_rationale": "High sensitivity PII on HDD maps to DoD 3-Pass overwrite",
            "method_used": "DoD 5220.22-M",
            "nist_category": "Clear (Enhanced)",
            "passes_completed": 3,
            "elapsed_seconds": 0.45,
            "pre_wipe_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "post_wipe_hash": "f2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2",
            "verification_status": "COMPLIANT_PASS"
        }
        pdf_path = os.path.join(self.test_dir, "cert_test.pdf")
        generated_path = reporter.generate_pdf_certificate(cert_data, pdf_path)
        self.assertTrue(os.path.exists(generated_path))
        self.assertGreater(os.path.getsize(generated_path), 1000)

if __name__ == "__main__":
    unittest.main()
