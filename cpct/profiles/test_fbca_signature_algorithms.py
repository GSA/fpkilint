# Run from the cpct directory: python -m unittest profiles.test_fbca_signature_algorithms
import glob
import json
import os
import unittest

from asn1crypto import algos

from fpkilint.cert_utils import parse_certificate
from fpkilint.profile_conformance import check_cert_conformance

CPCT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE_CERT = os.path.join(os.path.dirname(CPCT_DIR), 'testdata', 'certs', 'parse_cert_binary.cer')

# Section 2 of the FBCA 2.0 profiles, which every worksheet refers to
PERMITTED = [
    '1.2.840.113549.1.1.10',  # RSASSA-PSS
    '1.2.840.113549.1.1.11',  # SHA-256 with RSA
    '1.2.840.113549.1.1.12',  # SHA-384 with RSA
    '1.2.840.113549.1.1.13',  # SHA-512 with RSA
    '1.2.840.10045.4.3.2',  # ECDSA with SHA-256
    '1.2.840.10045.4.3.3',  # ECDSA with SHA-384
    '1.2.840.10045.4.3.4',  # ECDSA with SHA-512
]
NOT_PERMITTED = [
    '1.2.840.113549.1.1.4',  # MD5 with RSA
    '1.2.840.113549.1.1.14',  # SHA-224 with RSA
]
SHA1 = [
    '1.2.840.113549.1.1.5',  # SHA-1 with RSA
    '1.2.840.10040.4.3',  # DSA with SHA-1
    '1.2.840.10045.4.1',  # ECDSA with SHA-1
]


def load_base_cert():
    with open(BASE_CERT, 'rb') as f:
        return parse_certificate(f.read())


class FbcaSignatureAlgorithmTests(unittest.TestCase):
    """https://github.com/GSA/fpkilint/issues/92"""

    def check(self, oid, version='2.0'):
        """Signature algorithm analysis for each FBCA profile of a version"""
        cert = load_base_cert()
        cert['signature_algorithm'] = algos.SignedDigestAlgorithm({'algorithm': oid})
        cert['tbs_certificate']['signature'] = algos.SignedDigestAlgorithm({'algorithm': oid})
        # only the signature algorithm matters here
        cert['tbs_certificate']['extensions'] = []
        profiles = glob.glob(os.path.join(CPCT_DIR, 'fpkilint', 'profiles', 'fbca', version, '*.json'))
        self.assertTrue(profiles)
        for profile in profiles:
            with open(profile) as f:
                rows, _, _ = check_cert_conformance(cert, json.load(f))
            yield version + '/' + os.path.basename(profile), rows['signature_algorithm'].analysis.strip()

    def test_permitted(self):
        for oid in PERMITTED:
            for profile, analysis in self.check(oid):
                with self.subTest(oid, profile=profile):
                    self.assertEqual(analysis, '')

    def test_not_permitted(self):
        for oid in NOT_PERMITTED:
            for profile, analysis in self.check(oid):
                with self.subTest(oid, profile=profile):
                    self.assertEqual(analysis, '**FAIL**: Signature algorithm not permitted')

    def test_sha1_not_permitted(self):
        for version in ('1.8', '1.9', '2.0'):
            for oid in SHA1:
                for profile, analysis in self.check(oid, version):
                    with self.subTest(oid, profile=profile):
                        self.assertEqual(analysis, '**FAIL**: Signature algorithm not permitted')
