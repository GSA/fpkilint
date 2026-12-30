# Run from the cpct directory: python -m unittest profiles.test_common_subject_organization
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


OPEN_PROFILES = [
    'ssp-01-self-signed.json',
    'ssp-02-self-issued-ca.json',
    'ssp-03-cross-certificate.json',
    'ssp-04-intermediate-ca.json',
    'ssp-13-delegated-ocsp.json',
]


class CommonSubjectOrganizationTests(unittest.TestCase):
    """https://github.com/GSA/fpkilint/issues/80"""

    def check(self, profile, organization, country='US'):
        cert = load_base_cert()
        cert['tbs_certificate']['subject'] = x509.Name.build({
            'country_name': country, 'organization_name': organization, 'common_name': 'Example CA'})
        # only the subject matters here
        cert['tbs_certificate']['extensions'] = x509.Extensions([])
        return lint(cert, 'common-ssp/2.2/' + profile, 'subject')

    def test_any_organization_is_permitted(self):
        for profile in OPEN_PROFILES:
            for organization in ('Example Company', 'U.S. Government'):
                with self.subTest(profile=profile, organization=organization):
                    self.assertNotIn('is not permitted', self.check(profile, organization))

    def test_country_is_still_checked(self):
        for profile in OPEN_PROFILES:
            with self.subTest(profile):
                self.assertIn('= CA\' is not permitted', self.check(profile, 'Example Company', 'CA'))

    def test_subscriber_profiles_still_require_us_government(self):
        for profile in ('ssp-05-piv-content-signing.json', 'ssp-06-piv-auth.json',
                        'ssp-15-pivi-content-signing.json'):
            with self.subTest(profile):
                self.assertIn('Example Company\' is not permitted', self.check(profile, 'Example Company'))
