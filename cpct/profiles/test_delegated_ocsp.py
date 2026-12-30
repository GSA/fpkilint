# Run from the cpct directory: python -m unittest profiles.test_delegated_ocsp
import json
import os
import unittest
from datetime import datetime, timedelta, timezone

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


PROFILES = [
    'common-ssp/2.4/ssp-13-delegated-ocsp.json',
    'common-ssp/2.2/ssp-13-delegated-ocsp.json',
    'fbca/2.0/pivi-09-delegated-ocsp.json',
]


def cert_with_extension(name, value, critical=False):
    cert = load_base_cert()
    cert['tbs_certificate']['extensions'] = x509.Extensions([
        {'extn_id': name, 'critical': critical, 'extn_value': value}])
    return cert


class DelegatedOcspTests(unittest.TestCase):
    """https://github.com/GSA/fpkilint/issues/81"""

    def test_basic_constraints(self):
        for profile in PROFILES:
            with self.subTest(profile):
                # cA defaults to FALSE, so an end entity's value is an empty SEQUENCE
                cert = cert_with_extension('basic_constraints', x509.BasicConstraints.load(b'\x30\x00'))
                self.assertEqual(lint(cert, profile, 'basic_constraints').strip(), '')

                cert = cert_with_extension('basic_constraints', x509.BasicConstraints({'ca': True}))
                self.assertIn('CA flag is not permitted', lint(cert, profile, 'basic_constraints'))

    def test_validity_period(self):
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        for profile in PROFILES:
            # the linter pads the 120 day limit by 2 days
            for days, permitted in ((45, True), (120, True), (130, False)):
                with self.subTest(profile=profile, days=days):
                    cert = load_base_cert()
                    cert['tbs_certificate']['validity'] = {
                        'not_before': x509.Time({'utc_time': start}),
                        'not_after': x509.Time({'utc_time': start + timedelta(days=days)})}
                    check = self.assertNotIn if permitted else self.assertIn
                    check('Validity period exceeds 120 days', lint(cert, profile, 'validity'))
                    self.assertNotIn('exceeds 31 days', lint(cert, profile, 'validity'))

    def test_eku(self):
        for profile in PROFILES:
            with self.subTest(profile):
                cert = cert_with_extension('extended_key_usage', x509.ExtKeyUsageSyntax(['ocsp_signing']), True)
                self.assertEqual(lint(cert, profile, 'eku').strip(), '')

                cert = cert_with_extension('extended_key_usage',
                                           x509.ExtKeyUsageSyntax(['ocsp_signing', 'email_protection']), True)
                self.assertIn('(1.3.6.1.5.5.7.3.4) is not permitted', lint(cert, profile, 'eku'))
