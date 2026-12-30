# Run from the cpct directory: python -m unittest profiles.test_package
import os
import unittest
from datetime import date

from asn1crypto.x509 import Certificate

from fpkilint import PROFILE_CATALOG_PATH
from fpkilint.assessment_clock import assessment_date
from fpkilint.binary_utils import der2ascii, python_der_to_text
from fpkilint.cert_utils import parse_certificate
from fpkilint.profile_conformance import lint_validity

CPCT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE_CERT = os.path.join(os.path.dirname(CPCT_DIR), 'testdata', 'certs', 'parse_cert_binary.cer')


class ProfileCatalogTests(unittest.TestCase):
    def test_copy_at_old_path_matches(self):
        """Other projects read profiles/profiles.json from this repository, so update both files together"""
        with open(os.path.join(CPCT_DIR, 'profiles', 'profiles.json')) as old, open(PROFILE_CATALOG_PATH) as current:
            self.assertEqual(old.read(), current.read())


class AssessmentDateTests(unittest.TestCase):
    """The test certificate is valid from 2016-12-15 to 2019-12-15"""

    def setUp(self):
        with open(BASE_CERT, 'rb') as f:
            self.cert = parse_certificate(f.read())
        self.assertIsInstance(self.cert, Certificate)

    def validity(self):
        return lint_validity({}, self.cert).content

    def test_expired_today(self):
        self.assertIn('Certificate is expired', self.validity())

    def test_valid_as_of_an_earlier_date(self):
        with assessment_date(date(2018, 1, 1)):
            self.assertNotIn('Certificate is expired', self.validity())
        self.assertIn('Certificate is expired', self.validity())


class Der2AsciiTests(unittest.TestCase):
    NULL = b'\x05\x00'

    def test_bundled_program_and_python_fallback(self):
        self.assertEqual(der2ascii(self.NULL).strip(), 'NULL {}')
        self.assertEqual(python_der_to_text(self.NULL), 'NULL {}')
