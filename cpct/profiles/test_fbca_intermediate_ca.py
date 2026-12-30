# Run from the cpct directory: python -m unittest profiles.test_fbca_intermediate_ca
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


PROFILE = 'fbca/2.0/4-intermediate-ca.json'
P7C = 'http://example.com/issued.p7c'


def extension(name, value, critical=False):
    return {'extn_id': name, 'critical': critical, 'extn_value': value}


def http_uri(url):
    return x509.GeneralName('uniform_resource_identifier', url)


def extensions(**changes):
    """Extensions of a certificate that follows worksheet 4, with changes. None leaves one out."""
    values = {
        'key_usage': extension('key_usage', x509.KeyUsage({'key_cert_sign', 'crl_sign'}), True),
        'basic_constraints': extension('basic_constraints', x509.BasicConstraints({'ca': True}), True),
        'key_identifier': extension('key_identifier', x509.OctetString(b'\x01' * 20)),
        'authority_key_identifier': extension(
            'authority_key_identifier', x509.AuthorityKeyIdentifier({'key_identifier': b'\x02' * 20})),
        'subject_information_access': extension('subject_information_access', x509.SubjectInfoAccessSyntax([
            {'access_method': 'ca_repository', 'access_location': http_uri(P7C)}])),
        'authority_information_access': extension('authority_information_access', x509.AuthorityInfoAccessSyntax([
            {'access_method': 'ca_issuers', 'access_location': http_uri(P7C)}])),
        'crl_distribution_points': extension('crl_distribution_points', x509.CRLDistributionPoints([
            {'distribution_point': x509.DistributionPointName(
                'full_name', [http_uri('http://example.com/ca.crl')])}])),
        'certificate_policies': extension('certificate_policies', x509.CertificatePolicies([
            {'policy_identifier': '2.16.840.1.101.3.2.1.3.3'}])),
    }
    values.update(changes)
    return [v for v in values.values() if v is not None]


def failures(**changes):
    cert = load_base_cert()
    tbs = cert['tbs_certificate']
    tbs['subject'] = x509.Name.build({'country_name': 'US', 'organization_name': 'Example Company',
                                      'common_name': 'Example Intermediate CA'})
    for algorithm in (tbs['signature'], cert['signature_algorithm']):
        algorithm['algorithm'] = 'sha384_rsa'
    tbs['extensions'] = x509.Extensions(extensions(**changes))
    with open(os.path.join(CPCT_DIR, 'fpkilint', 'profiles', PROFILE)) as f:
        rows, others, _ = check_cert_conformance(cert, json.load(f))
    rows.update(others)
    return {name: row.analysis.strip() for name, row in rows.items() if '**FAIL**' in row.analysis}


class FbcaIntermediateCaTests(unittest.TestCase):
    """FBCA 2.0 worksheet 4"""

    def test_in_profile_list(self):
        with open(os.path.join(CPCT_DIR, 'fpkilint', 'profile_catalog.json')) as f:
            templates = [cert_type['template'] for profile in json.load(f)['profiles']
                         for version in profile['versions'] for cert_type in version['cert_types']]
        self.assertEqual(templates.count(PROFILE), 1)

    def test_minimal_certificate_passes(self):
        self.assertEqual(failures(), {})

    def test_policy_mappings_are_not_permitted(self):
        mappings = x509.PolicyMappings([{'issuer_domain_policy': '2.16.840.1.101.3.2.1.3.3',
                                         'subject_domain_policy': '1.2.3.4'}])
        self.assertEqual(failures(policy_mappings=extension('policy_mappings', mappings)),
                         {'policy_mappings': '**FAIL**: Policy Mappings is not permitted'})

    def test_inhibit_any_policy(self):
        self.assertEqual(failures(inhibit_any_policy=extension('inhibit_any_policy', x509.Integer(0), True)), {})
        self.assertEqual(failures(inhibit_any_policy=extension('inhibit_any_policy', x509.Integer(0))),
                         {'inhibit_any': '**FAIL**: Inhibit Any Policy must be marked critical'})
        self.assertIn('exceeds permitted maximum of 0',
                      failures(inhibit_any_policy=extension('inhibit_any_policy', x509.Integer(1), True))['inhibit_any'])

    def test_policy_constraints(self):
        def check(critical=True, **fields):
            value = x509.PolicyConstraints(fields)
            return failures(policy_constraints=extension('policy_constraints', value, critical)).get(
                'policy_constraints', '')

        self.assertEqual(check(require_explicit_policy=0, inhibit_policy_mapping=0), '')
        self.assertIn('must be marked critical', check(False, require_explicit_policy=0, inhibit_policy_mapping=0))
        self.assertIn('Inhibit policy mapping is missing', check(require_explicit_policy=0))
        self.assertIn('exceeds permitted maximum of 0', check(require_explicit_policy=0, inhibit_policy_mapping=1))

    def test_sia_is_optional_only_with_path_length_zero(self):
        path_length_zero = extension(
            'basic_constraints', x509.BasicConstraints({'ca': True, 'path_len_constraint': 0}), True)
        self.assertEqual(failures(subject_information_access=None, basic_constraints=path_length_zero), {})
        self.assertIn('CA Repository URI is required', failures(subject_information_access=None)['sia'])
