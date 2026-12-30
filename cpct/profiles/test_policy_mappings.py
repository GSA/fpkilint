# Run from the cpct directory: python -m unittest profiles.test_policy_mappings
import json
import os
import unittest

from asn1crypto import x509

from fpkilint.cert_utils import parse_certificate
from fpkilint.profile_conformance import ConfigEntry, check_cert_conformance, lint_policy_mappings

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


class PolicyMappingsTests(unittest.TestCase):
    """https://github.com/GSA/fpkilint/issues/86"""

    def setUp(self):
        self.cert = load_base_cert()
        extension_names = [e['extn_id'].native for e in self.cert['tbs_certificate']['extensions']]
        self.assertIn('policy_mappings', extension_names)

    def test_intermediate_ca_profiles(self):
        for version in ('2.0', '2.1', '2.2', '2.4'):
            with self.subTest(version):
                analysis = lint(self.cert, 'common-ssp/{}/ssp-04-intermediate-ca.json'.format(version),
                                'policy_mappings')
                self.assertIn('**FAIL**: Policy Mappings is not permitted', analysis)
                self.assertNotIn('Bad permitted policy mapping configuration', analysis)

    def test_bad_configuration_is_reported(self):
        for value in ('1', '1.2.3:1.2.3'):
            with self.subTest(value):
                present, permitted = ConfigEntry(), ConfigEntry()
                present.value, present.oid = '0', '2.5.29.33'
                permitted.value = value
                row = lint_policy_mappings({'present': present, 'permitted': permitted}, self.cert)
                self.assertIn('Bad permitted policy mapping configuration', row.analysis)
