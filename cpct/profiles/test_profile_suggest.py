import json
import os
import unittest
from asn1crypto import x509

from fpkilint import PROFILE_CATALOG_PATH
from fpkilint.cert_utils import parse_certificate
from profiles.profile_suggest import suggest_profile

CPCT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE_CERT = os.path.join(os.path.dirname(CPCT_DIR), 'testdata', 'certs', 'parse_cert_binary.cer')


def _load_profiles():
    with open(PROFILE_CATALOG_PATH) as f:
        return json.load(f)


def _cert_with_extensions(exts, same_issuer_subject=True):
    with open(BASE_CERT, 'rb') as f:
        cert = parse_certificate(f.read())
    if not same_issuer_subject:
        cert['tbs_certificate']['subject'] = x509.Name.build({'common_name': 'Subordinate CA'})
    else:
        cert['tbs_certificate']['subject'] = cert['tbs_certificate']['issuer']
    cert['tbs_certificate']['extensions'] = x509.Extensions(exts)
    return cert


class ProfileSuggestTests(unittest.TestCase):
    def setUp(self):
        self.profiles = _load_profiles()

    def _type_name(self, p_idx, v_idx, t_idx):
        p = self.profiles['profiles'][p_idx]
        return p['name'], p['versions'][v_idx]['cert_types'][t_idx]['cert_type']

    def test_root_vs_self_issued_ca(self):
        ski = b'\x01\x02\x03\x04'
        root = _cert_with_extensions([
            {'extn_id': 'basic_constraints', 'critical': True, 'extn_value': x509.BasicConstraints({'ca': True})},
            {'extn_id': 'key_identifier', 'critical': False, 'extn_value': ski},
            {'extn_id': 'authority_key_identifier', 'critical': False,
             'extn_value': x509.AuthorityKeyIdentifier({'key_identifier': ski})},
        ])
        p, v, t, _ = suggest_profile(root, self.profiles)
        self.assertEqual(self._type_name(p, v, t)[1], 'Self-Signed (Root)')

        rollover = _cert_with_extensions([
            {'extn_id': 'basic_constraints', 'critical': True, 'extn_value': x509.BasicConstraints({'ca': True})},
            {'extn_id': 'key_identifier', 'critical': False, 'extn_value': ski},
            {'extn_id': 'authority_key_identifier', 'critical': False,
             'extn_value': x509.AuthorityKeyIdentifier({'key_identifier': b'\x09\x08\x07\x06'})},
        ])
        p, v, t, _ = suggest_profile(rollover, self.profiles)
        self.assertEqual(self._type_name(p, v, t)[1], 'Self-Issued CA')

    def test_intermediate_vs_cross_ca(self):
        inter = _cert_with_extensions([
            {'extn_id': 'basic_constraints', 'critical': True, 'extn_value': x509.BasicConstraints({'ca': True})},
        ], same_issuer_subject=False)
        p, v, t, _ = suggest_profile(inter, self.profiles)
        self.assertEqual(self._type_name(p, v, t)[1], 'Intermediate CA')

        cross = _cert_with_extensions([
            {'extn_id': 'basic_constraints', 'critical': True, 'extn_value': x509.BasicConstraints({'ca': True})},
            {'extn_id': 'policy_mappings', 'critical': True,
             'extn_value': x509.PolicyMappings([{'issuer_domain_policy': '2.16.840.1.101.3.2.1.3.6',
                                                'subject_domain_policy': '2.16.840.1.101.3.2.1.3.1'}])},
        ], same_issuer_subject=False)
        p, v, t, _ = suggest_profile(cross, self.profiles)
        self.assertEqual(self._type_name(p, v, t)[1], 'Cross Certificate')

    def test_end_entity_eku_and_key_usage(self):
        cases = [
            ('1.3.6.1.5.5.7.3.9', None, 'Delegated OCSP Responder'),
            ('2.16.840.1.101.3.6.8', None, 'PIV Card Authentication'),
            ('2.16.840.1.101.3.6.7', None, 'PIV Content Signing'),
            ('2.16.840.1.101.3.8.7', None, 'Content Signing'),
            ('1.3.6.1.4.1.311.20.2.2', None, 'PIV Authentication'),
        ]
        for eku_oid, ku, expected in cases:
            with self.subTest(expected=expected, eku=eku_oid):
                exts = [
                    {'extn_id': 'basic_constraints', 'critical': True, 'extn_value': x509.BasicConstraints({'ca': False})},
                    {'extn_id': 'extended_key_usage', 'critical': False, 'extn_value': x509.ExtKeyUsageSyntax([eku_oid])},
                ]
                if ku is not None:
                    exts.append({'extn_id': 'key_usage', 'critical': True, 'extn_value': x509.KeyUsage(ku)})
                cert = _cert_with_extensions(exts, same_issuer_subject=False)
                p, v, t, _ = suggest_profile(cert, self.profiles)
                self.assertEqual(self._type_name(p, v, t)[1], expected)

        km = _cert_with_extensions([
            {'extn_id': 'key_usage', 'critical': True, 'extn_value': x509.KeyUsage({'key_encipherment'})},
        ], same_issuer_subject=False)
        self.assertEqual(self._type_name(*suggest_profile(km, self.profiles)[:3])[1], 'Key Management')

        sig = _cert_with_extensions([
            {'extn_id': 'key_usage', 'critical': True, 'extn_value': x509.KeyUsage({'digital_signature', 'non_repudiation'})},
        ], same_issuer_subject=False)
        self.assertEqual(self._type_name(*suggest_profile(sig, self.profiles)[:3])[1], 'Signature')

        auth = _cert_with_extensions([
            {'extn_id': 'key_usage', 'critical': True, 'extn_value': x509.KeyUsage({'digital_signature'})},
        ], same_issuer_subject=False)
        self.assertEqual(self._type_name(*suggest_profile(auth, self.profiles)[:3])[1], 'Authentication')

    def test_policy_oid_selects_profile_document(self):
        # FBCA 2.0 PIV-I (.3.18 / .3.19 / .3.20 + 3.8.7 EKU)
        fbca_pivi_auth = _cert_with_extensions([
            {'extn_id': 'certificate_policies', 'critical': False,
             'extn_value': x509.CertificatePolicies([{'policy_identifier': '2.16.840.1.101.3.2.1.3.18'}])},
            {'extn_id': 'extended_key_usage', 'critical': False,
             'extn_value': x509.ExtKeyUsageSyntax(['1.3.6.1.4.1.311.20.2.2'])},
        ], same_issuer_subject=False)
        p, v, t, _ = suggest_profile(fbca_pivi_auth, self.profiles)
        self.assertEqual(self._type_name(p, v, t), ('Federal PKI / Federal Bridge', 'Authentication'))

        fbca_pivi_cs = _cert_with_extensions([
            {'extn_id': 'certificate_policies', 'critical': False,
             'extn_value': x509.CertificatePolicies([{'policy_identifier': '2.16.840.1.101.3.2.1.3.20'}])},
            {'extn_id': 'extended_key_usage', 'critical': False,
             'extn_value': x509.ExtKeyUsageSyntax(['2.16.840.1.101.3.8.7'])},
        ], same_issuer_subject=False)
        p, v, t, _ = suggest_profile(fbca_pivi_cs, self.profiles)
        self.assertEqual(self._type_name(p, v, t), ('Federal PKI / Federal Bridge', 'Content Signing'))

        # Common Derived PIV Auth Hardware (.3.41)
        derived_hw = _cert_with_extensions([
            {'extn_id': 'certificate_policies', 'critical': False,
             'extn_value': x509.CertificatePolicies([{'policy_identifier': '2.16.840.1.101.3.2.1.3.41'}])},
            {'extn_id': 'extended_key_usage', 'critical': False,
             'extn_value': x509.ExtKeyUsageSyntax(['1.3.6.1.4.1.311.20.2.2'])},
        ], same_issuer_subject=False)
        p, v, t, _ = suggest_profile(derived_hw, self.profiles)
        self.assertEqual(self._type_name(p, v, t), ('Common Policy SSP Program', 'Derived PIV Auth'))

        # Common PIV-I (.3.45 / .3.46 / .3.47)
        common_pivi_auth = _cert_with_extensions([
            {'extn_id': 'certificate_policies', 'critical': False,
             'extn_value': x509.CertificatePolicies([{'policy_identifier': '2.16.840.1.101.3.2.1.3.45'}])},
            {'extn_id': 'extended_key_usage', 'critical': False,
             'extn_value': x509.ExtKeyUsageSyntax(['1.3.6.1.4.1.311.20.2.2'])},
        ], same_issuer_subject=False)
        p, v, t, _ = suggest_profile(common_pivi_auth, self.profiles)
        self.assertEqual(self._type_name(p, v, t), ('Common Policy SSP Program', 'Common PIV-I Authentication'))

        common_pivi_card = _cert_with_extensions([
            {'extn_id': 'certificate_policies', 'critical': False,
             'extn_value': x509.CertificatePolicies([{'policy_identifier': '2.16.840.1.101.3.2.1.3.46'}])},
            {'extn_id': 'extended_key_usage', 'critical': False,
             'extn_value': x509.ExtKeyUsageSyntax(['2.16.840.1.101.3.6.8'])},
        ], same_issuer_subject=False)
        p, v, t, _ = suggest_profile(common_pivi_card, self.profiles)
        self.assertEqual(self._type_name(p, v, t), ('Common Policy SSP Program', 'Common PIV-I Card Auth'))

        common_pivi_cs = _cert_with_extensions([
            {'extn_id': 'certificate_policies', 'critical': False,
             'extn_value': x509.CertificatePolicies([{'policy_identifier': '2.16.840.1.101.3.2.1.3.47'}])},
            {'extn_id': 'extended_key_usage', 'critical': False,
             'extn_value': x509.ExtKeyUsageSyntax(['2.16.840.1.101.3.8.7'])},
        ], same_issuer_subject=False)
        p, v, t, _ = suggest_profile(common_pivi_cs, self.profiles)
        self.assertEqual(self._type_name(p, v, t), ('Common Policy SSP Program', 'Common PIV-I Content Signing'))

        # CITE test policy OID (.48.5 -> .3.14 FBCA)
        cite_fbca = _cert_with_extensions([
            {'extn_id': 'certificate_policies', 'critical': False,
             'extn_value': x509.CertificatePolicies([{'policy_identifier': '2.16.840.1.101.3.2.1.48.5'}])},
            {'extn_id': 'key_usage', 'critical': True, 'extn_value': x509.KeyUsage({'key_encipherment'})},
        ], same_issuer_subject=False)
        p, v, t, _ = suggest_profile(cite_fbca, self.profiles)
        self.assertEqual(self._type_name(p, v, t), ('Federal PKI / Federal Bridge', 'Key Management'))

        # Common Device (.3.8, .3.36)
        for oid in ('2.16.840.1.101.3.2.1.3.8', '2.16.840.1.101.3.2.1.3.36'):
            dev = _cert_with_extensions([
                {'extn_id': 'certificate_policies', 'critical': False,
                 'extn_value': x509.CertificatePolicies([{'policy_identifier': oid}])},
                {'extn_id': 'key_usage', 'critical': True, 'extn_value': x509.KeyUsage({'digital_signature'})},
            ], same_issuer_subject=False)
            p, v, t, _ = suggest_profile(dev, self.profiles)
            self.assertEqual(self._type_name(p, v, t), ('Common Policy SSP Program', 'Device'))

        # Derived PIV / PIV Auth / Card Auth / Content Signing without optional EKU
        for oid, expected in (
            ('2.16.840.1.101.3.2.1.3.40', 'Derived PIV Auth'),
            ('2.16.840.1.101.3.2.1.3.41', 'Derived PIV Auth'),
            ('2.16.840.1.101.3.2.1.3.13', 'PIV Authentication'),
            ('2.16.840.1.101.3.2.1.3.17', 'PIV Card Authentication'),
            ('2.16.840.1.101.3.2.1.3.39', 'PIV Content Signing'),
        ):
            cert = _cert_with_extensions([
                {'extn_id': 'certificate_policies', 'critical': False,
                 'extn_value': x509.CertificatePolicies([{'policy_identifier': oid}])},
                {'extn_id': 'key_usage', 'critical': True, 'extn_value': x509.KeyUsage({'digital_signature'})},
            ], same_issuer_subject=False)
            p, v, t, _ = suggest_profile(cert, self.profiles)
            self.assertEqual(self._type_name(p, v, t), ('Common Policy SSP Program', expected))

        # Common .3.7 + smartcard logon -> Authentication (unless .3.13 is also present)
        hw_auth = _cert_with_extensions([
            {'extn_id': 'certificate_policies', 'critical': False,
             'extn_value': x509.CertificatePolicies([{'policy_identifier': '2.16.840.1.101.3.2.1.3.7'}])},
            {'extn_id': 'extended_key_usage', 'critical': False,
             'extn_value': x509.ExtKeyUsageSyntax(['1.3.6.1.4.1.311.20.2.2'])},
        ], same_issuer_subject=False)
        p, v, t, _ = suggest_profile(hw_auth, self.profiles)
        self.assertEqual(self._type_name(p, v, t), ('Common Policy SSP Program', 'Authentication'))

        # PIV-I Content Signing with custom issuer policy OID + 2.16.840.1.101.3.8.7 EKU -> FBCA
        pivi_custom_cs = _cert_with_extensions([
            {'extn_id': 'certificate_policies', 'critical': False,
             'extn_value': x509.CertificatePolicies([{'policy_identifier': '1.3.6.1.4.1.99999.1.2.3'}])},
            {'extn_id': 'extended_key_usage', 'critical': False,
             'extn_value': x509.ExtKeyUsageSyntax(['2.16.840.1.101.3.8.7'])},
        ], same_issuer_subject=False)
        p, v, t, _ = suggest_profile(pivi_custom_cs, self.profiles)
        self.assertEqual(self._type_name(p, v, t), ('Federal PKI / Federal Bridge', 'Content Signing'))

    def test_name_constraints_do_not_make_a_cross_certificate(self):
        inter = _cert_with_extensions([
            {'extn_id': 'basic_constraints', 'critical': True, 'extn_value': x509.BasicConstraints({'ca': True})},
            {'extn_id': 'name_constraints', 'critical': True, 'extn_value': x509.NameConstraints(
                {'permitted_subtrees': [{'base': x509.GeneralName('dns_name', 'example.com')}]})},
        ], same_issuer_subject=False)
        p, v, t, _ = suggest_profile(inter, self.profiles)
        self.assertEqual(self._type_name(p, v, t)[1], 'Intermediate CA')

    def test_issuer_pivi_policies(self):
        """PIV-I issuers' own policy OIDs belong to the FBCA profiles"""
        for policy, eku, expected in (
                ('2.16.840.1.113839.0.100.18.0', '1.3.6.1.4.1.311.20.2.2', 'Authentication'),
                ('2.16.840.1.113839.0.100.19.1', '2.16.840.1.101.3.6.8', 'Card Authentication'),
                ('2.16.840.1.114027.200.3.10.7.6', '1.3.6.1.4.1.311.20.2.2', 'Authentication')):
            with self.subTest(policy):
                cert = _cert_with_extensions([
                    {'extn_id': 'certificate_policies', 'critical': False,
                     'extn_value': x509.CertificatePolicies([{'policy_identifier': policy}])},
                    {'extn_id': 'extended_key_usage', 'critical': False, 'extn_value': x509.ExtKeyUsageSyntax([eku])},
                ], same_issuer_subject=False)
                p, v, t, _ = suggest_profile(cert, self.profiles)
                self.assertEqual(self._type_name(p, v, t), ('Federal PKI / Federal Bridge', expected))

    def test_other_fbca_profiles_when_available(self):
        """Falls back to Authentication until FBCA worksheets 7 and 8 are in the catalog"""
        fbca = next(p for p in self.profiles['profiles'] if p['name'] == 'Federal PKI / Federal Bridge')
        cert_types = fbca['versions'][0]['cert_types']
        for policy, expected in (('2.16.840.1.101.3.2.1.3.37', 'Device'),
                                 ('2.16.840.1.101.3.2.1.3.38', 'Device'),
                                 ('2.16.840.1.101.3.2.1.3.12', 'Authentication (Non-PIV-I)'),
                                 ('2.16.840.1.101.3.2.1.3.18', 'Authentication')):
            cert = _cert_with_extensions([
                {'extn_id': 'certificate_policies', 'critical': False,
                 'extn_value': x509.CertificatePolicies([{'policy_identifier': policy}])},
                {'extn_id': 'key_usage', 'critical': True, 'extn_value': x509.KeyUsage({'digital_signature'})},
            ], same_issuer_subject=False)
            others = [c for c in cert_types if c['cert_type'] not in ('Device', 'Authentication (Non-PIV-I)')]
            for available in (False, True):
                with self.subTest(policy, available=available):
                    fbca['versions'][0]['cert_types'] = others + available * [
                        {'cert_type': 'Device'}, {'cert_type': 'Authentication (Non-PIV-I)'}]
                    p, v, t, _ = suggest_profile(cert, self.profiles)
                    self.assertEqual(self._type_name(p, v, t)[1], expected if available else 'Authentication')

    def test_suggest_endpoint(self):
        import django
        from django.conf import settings
        from django.core.files.uploadedfile import SimpleUploadedFile
        from django.test import RequestFactory

        if not settings.configured:
            os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'cpct.settings')
            django.setup()
        from profiles.views import suggest

        rf = RequestFactory()
        with open(BASE_CERT, 'rb') as f:
            raw = f.read()
        resp = suggest(rf.post('/suggest/', {'file': SimpleUploadedFile('test.cer', raw)}))
        self.assertEqual(resp.status_code, 200)
        body = json.loads(resp.content)
        self.assertIn('profile', body)
        self.assertIn('version', body)
        self.assertIn('type', body)
        self.assertIn('cert_type', body)

        bad = suggest(rf.post('/suggest/', {'file': SimpleUploadedFile('bad.cer', b'not-a-cert')}))
        self.assertEqual(bad.status_code, 400)

        # parses as a certificate, but Basic Constraints holds a NULL instead of a SEQUENCE
        damaged = _cert_with_extensions([
            x509.Extension.load(b'\x30\x0c\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x02\x05\x00')])
        resp = suggest(rf.post('/suggest/', {'file': SimpleUploadedFile('damaged.cer', damaged.dump())}))
        self.assertEqual(resp.status_code, 400)

        get_resp = suggest(rf.get('/suggest/'))
        self.assertEqual(get_resp.status_code, 405)
