import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dlp_usb_monitor import detect_sensitive_rules, is_valid_pt_iban, is_valid_pt_nif


class TestDLPDetection(unittest.TestCase):
    def test_valid_pt_nif_detected(self) -> None:
        self.assertTrue(is_valid_pt_nif("212345672"))
        self.assertEqual(detect_sensitive_rules("NIF: 212345672"), ["PortugueseNIF"])

    def test_invalid_9_digit_number_ignored(self) -> None:
        self.assertFalse(is_valid_pt_nif("212345676"))
        self.assertEqual(detect_sensitive_rules("Ticket #212345676"), [])

    def test_valid_pt_iban_detected(self) -> None:
        iban = "PT50 0002 0123 1234 5678 9015 4"
        self.assertTrue(is_valid_pt_iban(iban))
        self.assertEqual(detect_sensitive_rules(f"IBAN={iban}"), ["IBAN_PT"])

    def test_invalid_pt_iban_ignored(self) -> None:
        self.assertFalse(is_valid_pt_iban("PT50 0002 0123 1234 5678 9015 0"))
        self.assertEqual(detect_sensitive_rules("PT50 0002 0123 1234 5678 9015 0"), [])

    def test_sensitive_keyword_detected(self) -> None:
        self.assertEqual(detect_sensitive_rules("Documento CONFIDENCIAL"), ["SensitiveKeyword"])
        self.assertEqual(detect_sensitive_rules("Relatorio publico"), [])


if __name__ == "__main__":
    unittest.main()
