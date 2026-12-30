# Run from the cpct directory: python -m unittest profiles.test_test_policy_oids
import json
import os
import unittest

from asn1crypto import x509

from fpkilint.certificate_policies import test_policy_to_production_map as test_to_production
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


PROFILES_DIR = os.path.join(CPCT_DIR, 'fpkilint', 'profiles')
UNRELATED_TEST_OID = '2.16.840.1.101.3.2.1.48.54'  # treasury-cp1


def lint_policies(profile, oids):
    cert = load_base_cert()
    cert['tbs_certificate']['extensions'] = x509.Extensions([{
        'extn_id': 'certificate_policies',
        'critical': False,
        'extn_value': x509.CertificatePolicies([{'policy_identifier': oid} for oid in oids])}])
    return lint(cert, profile, 'cert_policies').strip()


def required_policies(profile):
    with open(os.path.join(PROFILES_DIR, profile)) as f:
        for entry in json.load(f):
            if entry['Section'] == 'cert_policies' and entry['Item'] == 'required_policy_list':
                return entry['Value'].split()
    return []


class TestPolicyOidTests(unittest.TestCase):
    """https://github.com/GSA/fpkilint/issues/79"""

    def test_every_common_requirement_accepts_its_test_oid(self):
        production_to_test = {production: test for test, production in test_to_production.items()}
        self.assertEqual(len(production_to_test), len(test_to_production))

        checked = 0
        for version in ('2.2', '2.4'):
            for name in sorted(os.listdir(os.path.join(PROFILES_DIR, 'common-ssp', version))):
                profile = 'common-ssp/{}/{}'.format(version, name)
                for oid in required_policies(profile):
                    with self.subTest(profile=profile, oid=oid):
                        self.assertEqual(lint_policies(profile, [oid]), '')
                        self.assertEqual(lint_policies(profile, [production_to_test[oid]]), '')
                        checked += 1
        self.assertGreater(checked, 0)

    def test_wrong_test_oid_fails(self):
        # card authentication does not satisfy PIV authentication
        self.assertIn('requires the inclusion of 1 policies',
                      lint_policies('common-ssp/2.2/ssp-06-piv-auth.json', ['2.16.840.1.101.3.2.1.48.13']))
        # permits no other policies
        self.assertIn(UNRELATED_TEST_OID + ' is not permitted',
                      lint_policies('common-ssp/2.2/ssp-07-piv-card-auth.json', [UNRELATED_TEST_OID]))

    def test_only_one_policy_still_applies(self):
        # ssp-12 device permits only one of devices and devicesHardware
        self.assertIn('Too many matches',
                      lint_policies('common-ssp/2.2/ssp-12-device.json',
                                    ['2.16.840.1.101.3.2.1.48.10', '2.16.840.1.101.3.2.1.48.98']))
