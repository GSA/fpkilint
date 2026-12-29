# Run from the cpct directory: python -m unittest profiles.test_inhibit_any_policy
import json
import os
import unittest

from asn1crypto import x509

from fpkilint.cert_utils import parse_certificate
from fpkilint.profile_conformance import check_cert_conformance

CPCT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE_CERT = os.path.join(os.path.dirname(CPCT_DIR), 'testdata', 'certs', 'parse_cert_binary.cer')


def load_base_cert():
    with open(BASE_CERT, 'rb') as f:
        return parse_certificate(f.read())


def lint(cert, profile, section):
    """Analysis text for one section, or '' if the section produced no output"""
    with open(os.path.join(CPCT_DIR, 'fpkilint', 'profiles', profile)) as f:
        rows, _, _ = check_cert_conformance(cert, json.load(f))
    return rows[section].analysis if section in rows else ''


CA_PROFILES = [
    'common-ssp/2.2/ssp-03-cross-certificate.json',
    'common-ssp/2.2/ssp-04-intermediate-ca.json',
    'fbca/2.0/3-cross-certificate.json',
]


class InhibitAnyPolicyTests(unittest.TestCase):
    """https://github.com/GSA/fpkilint/issues/78"""

    def check(self, critical):
        cert = load_base_cert()
        cert['tbs_certificate']['extensions'] = x509.Extensions([
            {'extn_id': 'inhibit_any_policy', 'critical': critical, 'extn_value': x509.Integer(0)}])
        return {profile: lint(cert, profile, 'inhibit_any').strip() for profile in CA_PROFILES}

    def test_critical_passes(self):
        for profile, analysis in self.check(True).items():
            with self.subTest(profile):
                self.assertEqual(analysis, '')

    def test_not_critical_fails(self):
        for profile, analysis in self.check(False).items():
            with self.subTest(profile):
                self.assertEqual(analysis, '**FAIL**: Inhibit Any Policy must be marked critical')

    def test_absent(self):
        # worksheet 3 requires the extension in cross certificates, worksheet 4 makes it optional
        cert = load_base_cert()
        cert['tbs_certificate']['extensions'] = x509.Extensions([])
        for profile in CA_PROFILES:
            with self.subTest(profile):
                analysis = lint(cert, profile, 'inhibit_any').strip()
                if 'cross' in profile:
                    self.assertEqual(analysis, '**FAIL**: Inhibit Any Policy is missing')
                else:
                    self.assertEqual(analysis, '')
