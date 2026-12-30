# Run from the cpct directory: python -m unittest profiles.test_common_2_4
import json
import os
import unittest

from asn1crypto import algos, core, x509

from fpkilint.cert_utils import parse_certificate
from fpkilint.profile_conformance import check_cert_conformance

CPCT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE_CERT = os.path.join(os.path.dirname(CPCT_DIR), 'testdata', 'certs', 'parse_cert_binary.cer')
COMMON_DIR = os.path.join(CPCT_DIR, 'fpkilint', 'profiles', 'common-ssp')

COMMON_HARDWARE = '2.16.840.1.101.3.2.1.3.7'
EMAIL_PROTECTION = '1.3.6.1.5.5.7.3.4'
DOCUMENT_SIGNING = '1.3.6.1.4.1.311.10.3.12'

RSASSA_PSS = '1.2.840.113549.1.1.10'
SHA256_RSA = '1.2.840.113549.1.1.11'
SHA384_RSA = '1.2.840.113549.1.1.12'
SHA512_RSA = '1.2.840.113549.1.1.13'
SHA256_ECDSA = '1.2.840.10045.4.3.2'
SHA384_ECDSA = '1.2.840.10045.4.3.3'
SHA512_ECDSA = '1.2.840.10045.4.3.4'


def load_base_cert():
    with open(BASE_CERT, 'rb') as f:
        return parse_certificate(f.read())


def lint(cert, name, version='2.4'):
    """Failures for each section of one Common profile"""
    with open(os.path.join(COMMON_DIR, version, name + '.json')) as f:
        rows, others, _ = check_cert_conformance(cert, json.load(f))
    rows.update(others)
    return {section: row.analysis.strip() for section, row in rows.items() if '**FAIL**' in row.analysis}


def extension(name, value, critical=False):
    return {'extn_id': name, 'critical': critical, 'extn_value': value}


def eku(*oids, critical=False):
    return extension('extended_key_usage', x509.ExtKeyUsageSyntax(list(oids)), critical)


def http_uri(url):
    return x509.GeneralName('uniform_resource_identifier', url)


def policies(*oids):
    return extension('certificate_policies', x509.CertificatePolicies([{'policy_identifier': oid} for oid in oids]))


def delegated_signature_cert(name=None, **changes):
    """A certificate that follows worksheet 18, with changes. None leaves an extension out."""
    cert = load_base_cert()
    tbs = cert['tbs_certificate']
    tbs['subject'] = x509.Name.build(name or {
        'country_name': 'US', 'organization_name': 'U.S. Government', 'organizational_unit_name': 'Example Agency',
        'common_name': 'Chief Information Officer, Example Agency, Pat Example (Document Signing)'})
    tbs['validity'] = {'not_before': x509.Time('utc_time', '260101000000Z'),
                       'not_after': x509.Time('utc_time', '281230000000Z')}
    for algorithm in (tbs['signature'], cert['signature_algorithm']):
        algorithm['algorithm'] = SHA256_RSA
    holder = x509.Name.build({'country_name': 'US', 'organization_name': 'U.S. Government',
                              'common_name': 'Sam Example'})
    values = {
        'key_usage': extension('key_usage', x509.KeyUsage({'digital_signature', 'non_repudiation'}), True),
        'extended_key_usage': eku(EMAIL_PROTECTION, DOCUMENT_SIGNING),
        'key_identifier': extension('key_identifier', core.OctetString(b'\x01' * 20)),
        'authority_key_identifier': extension(
            'authority_key_identifier', x509.AuthorityKeyIdentifier({'key_identifier': b'\x02' * 20})),
        'subject_alt_name': extension('subject_alt_name', x509.GeneralNames([
            x509.GeneralName('directory_name', holder)])),
        'crl_distribution_points': extension('crl_distribution_points', x509.CRLDistributionPoints([
            {'distribution_point': x509.DistributionPointName(
                'full_name', [http_uri('http://example.com/ca.crl')])}])),
        'authority_information_access': extension('authority_information_access', x509.AuthorityInfoAccessSyntax([
            {'access_method': 'ca_issuers', 'access_location': http_uri('http://example.com/ca.p7c')},
            {'access_method': 'ocsp', 'access_location': http_uri('http://ocsp.example.com')}])),
        'certificate_policies': policies(COMMON_HARDWARE),
    }
    values.update(changes)
    tbs['extensions'] = x509.Extensions([value for value in values.values() if value is not None])
    return cert


class DelegatedSignatureTests(unittest.TestCase):
    """Worksheet 18, added to the Common profiles in version 2.3"""

    def failures(self, name=None, **changes):
        return lint(delegated_signature_cert(name, **changes), 'ssp-18-delegated-signature')

    def test_compliant_certificate_passes(self):
        self.assertEqual(self.failures(), {})

    def test_one_signature_purpose_is_enough(self):
        for oid in (EMAIL_PROTECTION, DOCUMENT_SIGNING):
            with self.subTest(oid):
                self.assertEqual(self.failures(extended_key_usage=eku(oid)), {})

    def test_authentication_purposes_fail(self):
        for oid in ('1.3.6.1.5.5.7.3.1',  # TLS server authentication
                    '1.3.6.1.5.5.7.3.2',  # TLS client authentication
                    '1.3.6.1.4.1.311.20.2.2',  # Microsoft smart card logon
                    '1.3.6.1.5.2.3.4',  # KPClientAuth
                    '1.3.6.1.5.5.7.3.21',  # secureShellClient
                    '2.5.29.37.0'):  # any
            with self.subTest(oid):
                failures = self.failures(extended_key_usage=eku(EMAIL_PROTECTION, oid))
                self.assertEqual(list(failures), ['eku'])
                self.assertIn(oid + ') is not permitted', failures['eku'])

    def test_required_extensions(self):
        for name, section in (('key_usage', 'key_usage'), ('extended_key_usage', 'eku'), ('key_identifier', 'skid'),
                              ('authority_key_identifier', 'akid'), ('subject_alt_name', 'san'),
                              ('crl_distribution_points', 'crldp'), ('authority_information_access', 'aia'),
                              ('certificate_policies', 'cert_policies')):
            with self.subTest(name):
                self.assertEqual(list(self.failures(**{name: None})), [section])

    def test_both_key_usages_are_required(self):
        for usage in ('digital_signature', 'non_repudiation'):
            with self.subTest(usage):
                key_usage = extension('key_usage', x509.KeyUsage({usage}), True)
                self.assertEqual(list(self.failures(key_usage=key_usage)), ['key_usage'])

    def test_hardware_policy_is_required(self):
        for oid in ('2.16.840.1.101.3.2.1.3.6', '2.16.840.1.101.3.2.1.3.16'):  # commonPolicy, commonHigh
            with self.subTest(oid):
                self.assertEqual(list(self.failures(certificate_policies=policies(oid))), ['cert_policies'])

    def test_common_name_is_required(self):
        failures = self.failures({'country_name': 'US', 'organization_name': 'U.S. Government'})
        self.assertEqual(list(failures), ['subject'])
        self.assertIn('Common Name is missing', failures['subject'])


class CommonProfileTests(unittest.TestCase):
    """Rules that follow the 2.4 worksheets rather than the tool's older Common profiles"""

    def test_ca_may_have_extended_key_usage(self):
        cert = load_base_cert()
        cert['tbs_certificate']['extensions'] = x509.Extensions([eku('1.3.6.1.5.5.7.3.9')])
        for name in ('ssp-02-self-issued-ca', 'ssp-03-cross-certificate', 'ssp-04-intermediate-ca'):
            with self.subTest(name):
                self.assertNotIn('eku', lint(cert, name))

    def test_piv_content_signing_purpose_must_be_critical(self):
        for critical in (True, False):
            with self.subTest(critical):
                cert = load_base_cert()
                cert['tbs_certificate']['extensions'] = x509.Extensions([
                    eku('2.16.840.1.101.3.6.7', critical=critical)])
                self.assertEqual('eku' in lint(cert, 'ssp-05-piv-content-signing'), not critical)

    def test_company_names(self):
        cert = load_base_cert()
        cert['tbs_certificate']['subject'] = x509.Name.build({
            'country_name': 'US', 'organization_name': 'Example Company', 'common_name': 'Example'})
        for name in ('ssp-02-self-issued-ca', 'ssp-03-cross-certificate', 'ssp-04-intermediate-ca',
                     'ssp-13-delegated-ocsp', 'ssp-06-piv-auth', 'ssp-18-delegated-signature'):
            with self.subTest(name):
                government_only = name in ('ssp-06-piv-auth', 'ssp-18-delegated-signature')
                self.assertEqual("'O = Example Company' is not permitted" in lint(cert, name).get('subject', ''),
                                 government_only)


class CommonPiviSignatureAlgorithmTests(unittest.TestCase):
    """Worksheets 15 to 17 list fewer algorithms than the other Common worksheets"""

    VERSIONS = ['2.4']

    def test_signature_algorithms(self):
        permitted = {RSASSA_PSS, SHA256_RSA, SHA256_ECDSA, SHA384_ECDSA}
        for version in self.VERSIONS:
            for name in ('ssp-15-pivi-content-signing', 'ssp-16-pivi-authentication', 'ssp-17-pivi-card-auth'):
                for oid in (RSASSA_PSS, SHA256_RSA, SHA384_RSA, SHA512_RSA,
                            SHA256_ECDSA, SHA384_ECDSA, SHA512_ECDSA):
                    with self.subTest(version=version, profile=name, oid=oid):
                        cert = load_base_cert()
                        cert['signature_algorithm'] = algos.SignedDigestAlgorithm({'algorithm': oid})
                        cert['tbs_certificate']['signature'] = algos.SignedDigestAlgorithm({'algorithm': oid})
                        self.assertEqual('signature_algorithm' in lint(cert, name, version), oid not in permitted)


if __name__ == '__main__':
    unittest.main()
