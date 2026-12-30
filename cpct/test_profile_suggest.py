import datetime
import json
import os
import unittest

from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier
from fastapi.testclient import TestClient
from pyasn1.codec.der import decoder as der_decoder, encoder as der_encoder
from pyasn1.type import univ
from pyasn1_modules import rfc5280

from app import app
from fpkilint.cert_utils import parse_certificate
from profile_suggest import suggest_profile

CPCT_DIR = os.path.dirname(os.path.abspath(__file__))
PROFILES_JSON = os.path.join(CPCT_DIR, "profiles", "profiles.json")
BASE_CERT = os.path.join(os.path.dirname(CPCT_DIR), "testdata", "certs", "parse_cert_binary.cer")

_TEST_KEY = ec.generate_private_key(ec.SECP256R1())


def _load_profiles():
    with open(PROFILES_JSON) as f:
        return json.load(f)


def _build_cert(extensions, same_issuer_subject=True):
    issuer = cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    subject = issuer if same_issuer_subject else cx509.Name([cx509.NameAttribute(NameOID.COMMON_NAME, "Test Sub")])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        cx509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(_TEST_KEY.public_key())
        .serial_number(cx509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
    )
    for ext, critical in extensions:
        builder = builder.add_extension(ext, critical=critical)
    der = builder.sign(_TEST_KEY, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    return parse_certificate(der)


class ForkProfileSuggestTests(unittest.TestCase):
    def setUp(self):
        self.profiles = _load_profiles()

    def _type_name(self, p_idx, v_idx, t_idx):
        p = self.profiles["profiles"][p_idx]
        v = p["versions"][v_idx]
        return p["name"], v["version"], v["cert_types"][t_idx]["cert_type"]

    def test_root_and_intermediate(self):
        ski = b"\x01\x02\x03\x04"
        root = _build_cert([
            (cx509.BasicConstraints(ca=True, path_length=None), True),
            (cx509.SubjectKeyIdentifier(ski), False),
            (cx509.AuthorityKeyIdentifier(key_identifier=ski, authority_cert_issuer=None, authority_cert_serial_number=None), False),
        ])
        p, v, t, _ = suggest_profile(root, self.profiles)
        self.assertEqual(self._type_name(p, v, t), ("Common Policy SSP Program", "2.2", "Self-Signed (Root)"))

        inter = _build_cert([
            (cx509.BasicConstraints(ca=True, path_length=None), True),
        ], same_issuer_subject=False)
        p, v, t, _ = suggest_profile(inter, self.profiles)
        self.assertEqual(self._type_name(p, v, t), ("Common Policy SSP Program", "2.2", "Intermediate CA"))

    def test_pqc_selects_draft_pqc_version(self):
        with open(BASE_CERT, "rb") as f:
            raw = f.read()
        asn1_cert, _ = der_decoder.decode(raw, asn1Spec=rfc5280.Certificate())
        asn1_cert["signatureAlgorithm"]["algorithm"] = univ.ObjectIdentifier("2.16.840.1.101.3.4.3.19")
        cert = parse_certificate(der_encoder.encode(asn1_cert))
        p, v, t, _ = suggest_profile(cert, self.profiles)
        self.assertEqual(self._type_name(p, v, t), ("Federal PKI / Federal Bridge", "Draft PQC", "Cross Certificate"))

    def test_upstream_review_oid_mappings(self):
        # FBCA 2.0 PIV-I (.3.20 + 3.8.7 EKU)
        fbca_pivi_cs = _build_cert([
            (cx509.CertificatePolicies([cx509.PolicyInformation(ObjectIdentifier("2.16.840.1.101.3.2.1.3.20"), None)]), False),
            (cx509.ExtendedKeyUsage([ObjectIdentifier("2.16.840.1.101.3.8.7")]), False),
        ], same_issuer_subject=False)
        self.assertEqual(
            self._type_name(*suggest_profile(fbca_pivi_cs, self.profiles)[:3]),
            ("Federal PKI / Federal Bridge", "2.0", "Content Signing"),
        )

        # FBCA Medium Device (.3.37)
        fbca_dev = _build_cert([
            (cx509.CertificatePolicies([cx509.PolicyInformation(ObjectIdentifier("2.16.840.1.101.3.2.1.3.37"), None)]), False),
            (cx509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), True),
        ], same_issuer_subject=False)
        self.assertEqual(
            self._type_name(*suggest_profile(fbca_dev, self.profiles)[:3]),
            ("Federal PKI / Federal Bridge", "2.0", "Authentication"),
        )

        # Common Derived PIV Auth Hardware (.3.41)
        derived_hw = _build_cert([
            (cx509.CertificatePolicies([cx509.PolicyInformation(ObjectIdentifier("2.16.840.1.101.3.2.1.3.41"), None)]), False),
            (cx509.ExtendedKeyUsage([ObjectIdentifier("1.3.6.1.4.1.311.20.2.2")]), False),
        ], same_issuer_subject=False)
        self.assertEqual(
            self._type_name(*suggest_profile(derived_hw, self.profiles)[:3]),
            ("Common Policy SSP Program", "2.2", "Derived PIV Auth"),
        )

        # Common PIV-I (.3.45 / .3.46 / .3.47)
        for oid, eku, expected in [
            ("2.16.840.1.101.3.2.1.3.45", "1.3.6.1.4.1.311.20.2.2", "Common PIV-I Authentication"),
            ("2.16.840.1.101.3.2.1.3.46", "2.16.840.1.101.3.6.8", "Common PIV-I Card Auth"),
            ("2.16.840.1.101.3.2.1.3.47", "2.16.840.1.101.3.8.7", "Common PIV-I Content Signing"),
        ]:
            cert = _build_cert([
                (cx509.CertificatePolicies([cx509.PolicyInformation(ObjectIdentifier(oid), None)]), False),
                (cx509.ExtendedKeyUsage([ObjectIdentifier(eku)]), False),
            ], same_issuer_subject=False)
            self.assertEqual(
                self._type_name(*suggest_profile(cert, self.profiles)[:3]),
                ("Common Policy SSP Program", "2.2", expected),
            )

        # CITE test policy OID (.48.5 -> .3.14 FBCA)
        cite_fbca = _build_cert([
            (cx509.CertificatePolicies([cx509.PolicyInformation(ObjectIdentifier("2.16.840.1.101.3.2.1.48.5"), None)]), False),
            (cx509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=True, data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), True),
        ], same_issuer_subject=False)
        self.assertEqual(
            self._type_name(*suggest_profile(cite_fbca, self.profiles)[:3]),
            ("Federal PKI / Federal Bridge", "2.0", "Key Management"),
        )

        # Common Device (.3.8, .3.36)
        for oid in ("2.16.840.1.101.3.2.1.3.8", "2.16.840.1.101.3.2.1.3.36"):
            dev = _build_cert([
                (cx509.CertificatePolicies([cx509.PolicyInformation(ObjectIdentifier(oid), None)]), False),
                (cx509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), True),
            ], same_issuer_subject=False)
            self.assertEqual(
                self._type_name(*suggest_profile(dev, self.profiles)[:3]),
                ("Common Policy SSP Program", "2.2", "Device"),
            )

        # Derived PIV / PIV Auth / Card Auth / Content Signing without optional EKU
        for oid, expected in (
            ("2.16.840.1.101.3.2.1.3.40", "Derived PIV Auth"),
            ("2.16.840.1.101.3.2.1.3.41", "Derived PIV Auth"),
            ("2.16.840.1.101.3.2.1.3.13", "PIV Authentication"),
            ("2.16.840.1.101.3.2.1.3.17", "PIV Card Authentication"),
            ("2.16.840.1.101.3.2.1.3.39", "PIV Content Signing"),
        ):
            cert = _build_cert([
                (cx509.CertificatePolicies([cx509.PolicyInformation(ObjectIdentifier(oid), None)]), False),
                (cx509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), True),
            ], same_issuer_subject=False)
            self.assertEqual(
                self._type_name(*suggest_profile(cert, self.profiles)[:3]),
                ("Common Policy SSP Program", "2.2", expected),
            )

        # Common .3.7 + smartcard logon -> Authentication (unless .3.13 is also present)
        hw_auth = _build_cert([
            (cx509.CertificatePolicies([cx509.PolicyInformation(ObjectIdentifier("2.16.840.1.101.3.2.1.3.7"), None)]), False),
            (cx509.ExtendedKeyUsage([ObjectIdentifier("1.3.6.1.4.1.311.20.2.2")]), False),
        ], same_issuer_subject=False)
        self.assertEqual(
            self._type_name(*suggest_profile(hw_auth, self.profiles)[:3]),
            ("Common Policy SSP Program", "2.2", "Authentication"),
        )

        # PIV-I Content Signing with custom issuer policy OID + 2.16.840.1.101.3.8.7 EKU -> FBCA
        pivi_custom_cs = _build_cert([
            (cx509.CertificatePolicies([cx509.PolicyInformation(ObjectIdentifier("1.3.6.1.4.1.99999.1.2.3"), None)]), False),
            (cx509.ExtendedKeyUsage([ObjectIdentifier("2.16.840.1.101.3.8.7")]), False),
        ], same_issuer_subject=False)
        self.assertEqual(
            self._type_name(*suggest_profile(pivi_custom_cs, self.profiles)[:3]),
            ("Federal PKI / Federal Bridge", "2.0", "Content Signing"),
        )

    def test_suggest_endpoint(self):
        client = TestClient(app)
        with open(BASE_CERT, "rb") as f:
            raw = f.read()
        resp = client.post("/suggest/", files={"file": ("test.cer", raw, "application/pkix-cert")})
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertIn("profile", body)
        self.assertIn("cert_type", body)

        bad = client.post("/suggest/", files={"file": ("bad.cer", b"not-a-cert", "application/octet-stream")})
        self.assertEqual(bad.status_code, 400)
