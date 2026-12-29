# Run from the cpct directory: python -m unittest profiles.tests
import glob
import json
import os
import unittest

from asn1crypto import algos, keys, x509

from fpkilint.cert_utils import parse_certificate
from fpkilint.html_output import analyze_certificate
from fpkilint.profile_conformance import check_cert_conformance

CPCT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CERTS_DIR = os.path.join(os.path.dirname(CPCT_DIR), 'testdata', 'certs')

SIGNATURE_PROFILE = 'common-ssp/2.2/ssp-08-ee-signature.json'
KEY_MANAGEMENT_PROFILE = 'common-ssp/2.2/ssp-09-key-management.json'

NOT_IN_PROFILE = '**WARN**: Algorithm not included in option set'


def load_cert(name):
    with open(os.path.join(CERTS_DIR, name), 'rb') as f:
        return parse_certificate(f.read())


def lint(cert, profile):
    with open(os.path.join(CPCT_DIR, 'fpkilint', 'profiles', profile)) as f:
        rows, _, _ = check_cert_conformance(cert, json.load(f))
    return rows


class PqcPublicKeyTests(unittest.TestCase):
    """Certificates with ML-DSA and ML-KEM keys must be linted, not crash with KeyError"""

    def check(self, cert_file, profile, name, oid, key_length):
        cert = load_cert(os.path.join('pqc', cert_file))

        row = lint(cert, profile)['subject_public_key_info']
        header, _, key_text = row.content.partition('\n\n')
        self.assertEqual(header, '{} ({})'.format(name, oid))
        key = cert['tbs_certificate']['subject_public_key_info']['public_key'].native
        self.assertEqual(len(key), key_length)
        # the display drops the unused bits octet, and must show the whole key
        self.assertEqual(bytes.fromhex(key_text), key)
        # the Common 2.2 profiles predate PQC
        self.assertEqual(row.analysis.strip(), NOT_IN_PROFILE)

        # the path the web page uses
        rows = analyze_certificate(cert, profile)[0]
        self.assertIn('Subject Public Key', [r['name'] for r in rows])

    def test_ml_dsa_44(self):
        self.check('ml_dsa_44.cer', SIGNATURE_PROFILE, 'ML-DSA-44', '2.16.840.1.101.3.4.3.17', 1312)

    def test_ml_dsa_65(self):
        self.check('ml_dsa_65.cer', SIGNATURE_PROFILE, 'ML-DSA-65', '2.16.840.1.101.3.4.3.18', 1952)

    def test_ml_dsa_87(self):
        self.check('ml_dsa_87.cer', SIGNATURE_PROFILE, 'ML-DSA-87', '2.16.840.1.101.3.4.3.19', 2592)

    def test_ml_kem_512(self):
        self.check('ml_kem_512.cer', KEY_MANAGEMENT_PROFILE, 'ML-KEM-512', '2.16.840.1.101.3.4.4.1', 800)

    def test_ml_kem_768(self):
        self.check('ml_kem_768.cer', KEY_MANAGEMENT_PROFILE, 'ML-KEM-768', '2.16.840.1.101.3.4.4.2', 1184)

    def test_ml_kem_1024(self):
        self.check('ml_kem_1024.cer', KEY_MANAGEMENT_PROFILE, 'ML-KEM-1024', '2.16.840.1.101.3.4.4.3', 1568)


class RsaPublicKeyTests(unittest.TestCase):
    """The PQC handling must not change how known algorithms are parsed and displayed"""

    def test_rsa(self):
        cert = load_cert('parse_cert_binary.cer')
        spki = cert['tbs_certificate']['subject_public_key_info']
        self.assertIsInstance(spki['public_key'].parsed, keys.RSAPublicKey)

        row = lint(cert, SIGNATURE_PROFILE)['subject_public_key_info']
        self.assertEqual(row.content.split('\n')[0],
                         'RSA-{} (1.2.840.113549.1.1.1)'.format(spki.bit_size))
        self.assertNotIn(NOT_IN_PROFILE, row.analysis)


class RsaPssPublicKeyTests(unittest.TestCase):
    """RSASSA-PSS keys need their own size calculation"""

    def test_rsassa_pss(self):
        cert = load_cert('parse_cert_binary.cer')
        spki = cert['tbs_certificate']['subject_public_key_info']
        rsa_size = spki.bit_size
        spki['algorithm'] = keys.PublicKeyAlgorithm({'algorithm': 'rsassa_pss'})
        # parse again so nothing cached for the RSA key carries over
        cert = parse_certificate(cert.dump(force=True))

        row = lint(cert, SIGNATURE_PROFILE)['subject_public_key_info']
        self.assertEqual(row.content.split('\n')[0],
                         'RSASSA-PSS-{} (1.2.840.113549.1.1.10)'.format(rsa_size))


class PqcSignatureAlgorithmTests(unittest.TestCase):
    """The PQC test certificates are signed with ML-DSA-87"""

    def test_ml_dsa_87_name(self):
        cert = load_cert(os.path.join('pqc', 'ml_dsa_44.cer'))
        row = lint(cert, SIGNATURE_PROFILE)['signature_algorithm']
        self.assertEqual(row.content.split('\n')[0], 'ML-DSA-87 (2.16.840.1.101.3.4.3.19)')


class EdwardsCurveTests(unittest.TestCase):
    """FPKI policy doesn't approve Ed25519, Ed448, X25519 or X448, so every profile must warn about them"""

    def check(self, cert, section, content, warning):
        # only the algorithms matter here, so leave the extension checks out of it
        cert['tbs_certificate']['extensions'] = x509.Extensions([])
        # parse again so nothing cached for the original algorithm carries over
        cert = parse_certificate(cert.dump(force=True))
        profiles = glob.glob(os.path.join(CPCT_DIR, 'fpkilint', 'profiles', '*', '*', '*.json'))
        self.assertTrue(profiles)
        for profile in profiles:
            with self.subTest(content, profile=profile):
                row = lint(cert, profile)[section]
                self.assertEqual(row.content.split('\n')[0], content)
                self.assertEqual(row.analysis.strip(), warning)

    def test_public_keys(self):
        for name, oid, key_length in [('X25519', '1.3.101.110', 32), ('X448', '1.3.101.111', 56),
                                      ('Ed25519', '1.3.101.112', 32), ('Ed448', '1.3.101.113', 57)]:
            cert = load_cert('parse_cert_binary.cer')
            cert['tbs_certificate']['subject_public_key_info'] = keys.PublicKeyInfo({
                'algorithm': {'algorithm': oid}, 'public_key': b'\x01' * key_length})
            self.check(cert, 'subject_public_key_info', '{} ({})'.format(name, oid), NOT_IN_PROFILE)

    def test_signatures(self):
        for name, oid in [('Ed25519', '1.3.101.112'), ('Ed448', '1.3.101.113')]:
            cert = load_cert('parse_cert_binary.cer')
            cert['signature_algorithm'] = algos.SignedDigestAlgorithm({'algorithm': oid})
            cert['tbs_certificate']['signature'] = algos.SignedDigestAlgorithm({'algorithm': oid})
            self.check(cert, 'signature_algorithm', '{} ({})'.format(name, oid),
                       '**WARN**: Signature algorithm not included in option set')
