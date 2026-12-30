# Run from the cpct directory: python -m unittest profiles.test_sample_certificates
import json
import os
import unittest

from asn1crypto import x509

from fpkilint.cert_utils import parse_certificate
from fpkilint.profile_conformance import check_cert_conformance

CPCT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROFILE_DIR = os.path.join(CPCT_DIR, 'fpkilint', 'profiles')
CERT_DIR = os.path.join(os.path.dirname(CPCT_DIR), 'testdata', 'certs', 'profiles')

# Sample name: (profile, {section: text of each failure expected in the -fail certificate})
# The number in a sample name is its worksheet in the published profile document.
SAMPLES = {
    'common-01-self-signed': ('common-ssp/2.2/ssp-01-self-signed.json', {
        'subject_public_key_info': ['Smaller than minimum key size'],
        'basic_constraints': ['must be marked critical'],
        'sia': ['Subject Information Access is missing']}),
    'common-02-self-issued': ('common-ssp/2.2/ssp-02-self-issued-ca.json', {
        'subject': ['issuer and subject names do not match'],
        'akid': ['Authority Key Identifier is missing'],
        'crldp': ['CRL Distribution Points is missing']}),
    'common-03-cross': ('common-ssp/2.2/ssp-03-cross-certificate.json', {
        'aia': ['HTTPS caIssuers (TLS) is not permitted'],
        'policy_mappings': ['Policy Mappings is missing'],
        'policy_constraints': ['Policy Constraints is missing']}),
    'common-04-intermediate': ('common-ssp/2.2/ssp-04-intermediate-ca.json', {
        'key_usage': ['cRLSign (6) is required'],
        'crldp': ['HTTP URI must appear before the LDAP URI'],
        'cert_policies': ['requires inclusion of one or more of the following policies']}),
    'common-13-delegated-ocsp': ('common-ssp/2.2/ssp-13-delegated-ocsp.json', {
        'validity': ['Validity period exceeds 120 days'],
        'eku': ['Client Authentication (1.3.6.1.5.5.7.3.2) is not permitted'],
        'ocsp_nocheck': ['OCSP No Check is missing']}),
    'fbca-01-self-signed': ('fbca/2.0/1-self-signed-ca.json', {
        'signature_algorithm': ['Signature algorithm not permitted'],
        'key_usage': ['cRLSign (6) is required'],
        'skid': ['Subject Key Identifier is missing']}),
    'fbca-02-self-issued': ('fbca/2.0/2-key-roll-over-ca.json', {
        'subject': ['issuer and subject names do not match'],
        'crldp': ['HTTP is missing'],
        'cert_policies': ['Certificate Policies is missing']}),
    'fbca-03-cross': ('fbca/2.0/3-cross-certificate.json', {
        'basic_constraints': ['must be marked critical'],
        'aia': ['Authority Information Access is missing'],
        'inhibit_any': ['must be marked critical']}),
    'fbca-04-intermediate': ('fbca/2.0/4-intermediate-ca.json', {
        'sia': ['CA Repository URI is required when path length constraint is absent'],
        'policy_mappings': ['Policy Mappings is not permitted'],
        'policy_constraints': ['Inhibit policy mapping is missing']}),
    'fbca-05-signature': ('fbca/2.0/5-ee-signature.json', {
        'key_usage': ['keyEncipherment (2) is not permitted'],
        'eku': ['Any Extended Key Usage (2.5.29.37.0) is not permitted'],
        'crldp': ['CRL Distribution Points is missing']}),
    'fbca-06-key-management': ('fbca/2.0/6-ee-key-management.json', {
        'key_usage': ['digitalSignature (0) is not permitted'],
        'eku': ['Extended Key Usage is missing'],
        'cert_policies': ['must not be marked critical']}),
    'fbca-09-pivi-authentication': ('fbca/2.0/pivi-05-authentication.json', {
        'eku': ['Any Extended Key Usage (2.5.29.37.0) is not permitted'],
        'san': ['Subject Alternate Name is missing'],
        'aia': ['OCSP is missing']}),
    'fbca-10-pivi-card-authentication': ('fbca/2.0/pivi-04-card-auth.json', {
        'subject': ['Common Name is not permitted', 'Serial Number is missing'],
        'eku': ['must be marked critical'],
        'san': ['Email is not permitted', 'UUID is missing']}),
    'fbca-11-pivi-content-signing': ('fbca/2.0/pivi-08-content-signing.json', {
        'key_usage': ['digitalSignature (0) is required', 'keyEncipherment (2) is not permitted'],
        'eku': ['(2.16.840.1.101.3.8.7) is missing'],
        'aia': ['OCSP is missing']}),
    'fbca-13-delegated-ocsp': ('fbca/2.0/pivi-09-delegated-ocsp.json', {
        'validity': ['Validity period exceeds 120 days'],
        'aia': ['OCSP is not permitted'],
        'ocsp_nocheck': ['OCSP No Check is missing']}),
}


def load(sample, result):
    with open(os.path.join(CERT_DIR, '{}-{}.cer'.format(sample, result)), 'rb') as f:
        return parse_certificate(f.read())


def lint(cert, sample):
    """{section: analysis} for each section with anything to report"""
    with open(os.path.join(PROFILE_DIR, SAMPLES[sample][0])) as f:
        rows, others, _ = check_cert_conformance(cert, json.load(f))
    rows.update(others)
    return {section: row.analysis for section, row in rows.items() if row.analysis}


def findings(sample, result):
    return lint(load(sample, result), sample)


class SampleCertificateTests(unittest.TestCase):
    """See testdata/certs/profiles/README.md"""

    def test_passing_certificates(self):
        for sample in SAMPLES:
            with self.subTest(sample):
                self.assertEqual(findings(sample, 'pass'), {})

    def test_ldaps_repository_is_not_permitted(self):
        """Section 5 of both profile documents permits only http and ldap URIs"""
        for sample in ('common-01-self-signed', 'common-03-cross', 'fbca-01-self-signed', 'fbca-03-cross'):
            for scheme, permitted in (('ldap', True), ('ldaps', False)):
                with self.subTest(sample, scheme=scheme):
                    cert = load(sample, 'pass')
                    sia = next(e for e in cert['tbs_certificate']['extensions']
                               if e['extn_id'].native == 'subject_information_access')
                    locations = sia['extn_value'].parsed
                    locations.append({'access_method': 'ca_repository', 'access_location': x509.GeneralName(
                        'uniform_resource_identifier', scheme + '://ldap.example.com/cn=Test%20CA')})
                    sia['extn_value'] = locations
                    self.assertEqual('LDAPS Repository (TLS) is not permitted' in
                                     lint(cert, sample).get('sia', ''), not permitted)

    def test_failing_certificates(self):
        for sample, (_, expected) in SAMPLES.items():
            with self.subTest(sample):
                found = findings(sample, 'fail')
                self.assertEqual(sorted(found), sorted(expected))
                for section, messages in expected.items():
                    for message in messages:
                        self.assertIn(message, found[section])

    def test_every_fbca_2_0_profile_has_samples(self):
        profiles = {'fbca/2.0/' + name for name in os.listdir(os.path.join(PROFILE_DIR, 'fbca', '2.0'))}
        self.assertEqual(profiles - {profile for profile, _ in SAMPLES.values()}, set())
