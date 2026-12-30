"""Generate the sample certificates in testdata/certs/profiles.

    pip install asn1crypto cryptography
    python testdata/make_profile_certs.py

Every certificate gets a new throwaway key, and no private key is saved. Requirements come from the worksheets in
section 6 of the Common Policy profiles version 2.2 and the FBCA profiles version 2.0, not from the linter's own rules.
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path

from asn1crypto import keys, x509
from asn1crypto.core import Null, OctetString
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

OUTPUT_DIR = Path(__file__).parent / 'certs' / 'profiles'
START = datetime(2026, 1, 1, tzinfo=timezone.utc)
YEAR = 365

P7C = 'http://example.com/ca.p7c'
CRL = 'http://example.com/ca.crl'
OCSP = 'http://ocsp.example.com'
LDAP_CRL = 'ldap://ldap.example.com/cn=Test%20CA,o=Example%20Company,c=US?certificateRevocationList;binary'
UUID = 'f81d4fae-7dec-11d0-a765-00a0c91e6bf6'  # the example in RFC 4122

COMMON_POLICY = '2.16.840.1.101.3.2.1.3.6'
COMMON_HARDWARE = '2.16.840.1.101.3.2.1.3.7'
FBCA_MEDIUM = '2.16.840.1.101.3.2.1.3.3'
FBCA_MEDIUM_HARDWARE = '2.16.840.1.101.3.2.1.3.12'
PIVI_HARDWARE = '2.16.840.1.101.3.2.1.3.18'
PIVI_CARD_AUTH = '2.16.840.1.101.3.2.1.3.19'
PIVI_CONTENT_SIGNING = '2.16.840.1.101.3.2.1.3.20'
COMPANY_POLICY = '1.3.6.1.4.1.99999.1'

CLIENT_AUTH = '1.3.6.1.5.5.7.3.2'
EMAIL_PROTECTION = '1.3.6.1.5.5.7.3.4'
OCSP_SIGNING = '1.3.6.1.5.5.7.3.9'
SMART_CARD_LOGON = '1.3.6.1.4.1.311.20.2.2'
ANY_EKU = '2.5.29.37.0'
PIV_CARD_AUTH_EKU = '2.16.840.1.101.3.6.8'
PIVI_CONTENT_SIGNING_EKU = '2.16.840.1.101.3.8.7'


def name(*parts):
    """A distinguished name with one attribute in each RDN, in order"""
    return x509.Name(name='', value=x509.RDNSequence([
        [{'type': kind, 'value': x509.PrintableString(value) if kind in ('country_name', 'serial_number')
          else x509.DirectoryString(name='utf8_string', value=value)}] for kind, value in parts]))


GOVERNMENT = [('country_name', 'US'), ('organization_name', 'U.S. Government'),
              ('organizational_unit_name', 'fpkilint test')]
COMPANY = [('country_name', 'US'), ('organization_name', 'Example Company'),
           ('organizational_unit_name', 'fpkilint test')]
GOVERNMENT_CA = name(*GOVERNMENT, ('common_name', 'Test CA'))
COMPANY_CA = name(*COMPANY, ('common_name', 'Test CA'))


def new_key(kind):
    if kind.startswith('rsa'):
        return rsa.generate_private_key(public_exponent=65537, key_size=int(kind[3:]))
    return ec.generate_private_key({'p256': ec.SECP256R1, 'p384': ec.SECP384R1}[kind]())


def public_key_info(key):
    return keys.PublicKeyInfo.load(key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


def uri(value):
    return x509.GeneralName('uniform_resource_identifier', value)


def access(*locations):
    return [{'access_method': method, 'access_location': uri(value)} for method, value in locations]


def key_usage(*bits):
    return x509.KeyUsage(set(bits))


def crl_dp(*uris):
    return x509.CRLDistributionPoints([
        {'distribution_point': x509.DistributionPointName('full_name', [uri(value)])} for value in uris])


def policies(*oids):
    return x509.CertificatePolicies([{'policy_identifier': oid} for oid in oids])


def mappings(*pairs):
    return x509.PolicyMappings([{'issuer_domain_policy': a, 'subject_domain_policy': b} for a, b in pairs])


def eku(*oids):
    return x509.ExtKeyUsageSyntax(list(oids))


CA_KEY_USAGE = key_usage('key_cert_sign', 'crl_sign')
NOT_CA = x509.BasicConstraints.load(b'\x30\x00')  # cA defaults to FALSE, which DER leaves out
SIA = x509.SubjectInfoAccessSyntax(access(('ca_repository', P7C)))
AIA = x509.AuthorityInfoAccessSyntax(access(('ca_issuers', P7C)))
AIA_WITH_OCSP = x509.AuthorityInfoAccessSyntax(access(('ca_issuers', P7C), ('ocsp', OCSP)))
CARD_UUID = x509.GeneralNames([uri('urn:uuid:' + UUID)])


def make(subject, issuer, days, extensions, key='rsa2048', signer=None, signature='sha256', self_signed=False):
    """
    Build and sign a certificate.
    :param extensions: {extension name: value, or (value, True) when critical}. None leaves an extension out. The two
        key identifiers are filled in from the keys unless given here
    """
    subject_key = new_key(key)
    issuer_key = subject_key if self_signed else new_key(signer or key)
    spki = public_key_info(subject_key)

    values = {'key_identifier': OctetString(spki.sha1)}
    if not self_signed:
        values['authority_key_identifier'] = x509.AuthorityKeyIdentifier(
            {'key_identifier': public_key_info(issuer_key).sha1})
    values.update(extensions)

    algorithm = {'algorithm': signature + ('_rsa' if isinstance(issuer_key, rsa.RSAPrivateKey) else '_ecdsa')}
    encoded = []
    for extension, value in values.items():
        if value is not None:
            value, critical = value if isinstance(value, tuple) else (value, False)
            encoded.append({'extn_id': extension, 'critical': critical, 'extn_value': value})
    tbs = x509.TbsCertificate({
        'version': 'v3', 'serial_number': int.from_bytes(spki.sha256[:8], 'big') | 1, 'signature': algorithm,
        'issuer': issuer, 'subject': subject, 'subject_public_key_info': spki, 'extensions': encoded,
        'validity': {'not_before': x509.Time({'utc_time': START}),
                     'not_after': x509.Time({'utc_time': START + timedelta(days=days)})}})

    digest = {'sha1': hashes.SHA1, 'sha256': hashes.SHA256, 'sha384': hashes.SHA384}[signature]()
    if isinstance(issuer_key, rsa.RSAPrivateKey):
        signed = issuer_key.sign(tbs.dump(), padding.PKCS1v15(), digest)
    else:
        signed = issuer_key.sign(tbs.dump(), ec.ECDSA(digest))
    return x509.Certificate({'tbs_certificate': tbs, 'signature_algorithm': algorithm, 'signature_value': signed})


def ca_extensions(policy, **changes):
    """What the CA worksheets have in common, apart from the self-signed ones"""
    return {'key_usage': (CA_KEY_USAGE, True), 'basic_constraints': (x509.BasicConstraints({'ca': True}), True),
            'subject_information_access': SIA, 'authority_information_access': AIA,
            'crl_distribution_points': crl_dp(CRL), 'certificate_policies': policies(policy), **changes}


def self_signed_extensions(**changes):
    return {'key_usage': (CA_KEY_USAGE, True), 'basic_constraints': (x509.BasicConstraints({'ca': True}), True),
            'subject_information_access': SIA, **changes}


def cross_extensions(policy, **changes):
    return ca_extensions(policy, **{
        'policy_mappings': mappings((policy, COMPANY_POLICY)),
        'policy_constraints': (x509.PolicyConstraints({'require_explicit_policy': 0, 'inhibit_policy_mapping': 0}),
                               True),
        'inhibit_any_policy': (x509.Integer(0), True), **changes})


def ocsp_extensions(policy, **changes):
    return {'key_usage': (key_usage('digital_signature'), True), 'extended_key_usage': (eku(OCSP_SIGNING), True),
            'basic_constraints': NOT_CA, 'authority_information_access': AIA,
            'certificate_policies': policies(policy), 'ocsp_no_check': Null(), **changes}


def subscriber_extensions(policy, usage, purposes, purposes_critical=False, **changes):
    return {'key_usage': (key_usage(*usage), True), 'extended_key_usage': (eku(*purposes), purposes_critical),
            'crl_distribution_points': crl_dp(CRL), 'authority_information_access': AIA_WITH_OCSP,
            'certificate_policies': policies(policy), **changes}


EMAIL = x509.GeneralNames([x509.GeneralName('rfc822_name', 'test@example.com')])
NON_CRITICAL_CA = x509.BasicConstraints({'ca': True})


def samples():
    """{file name: certificate}. Each failing certificate breaks requirements in three fields."""
    ten_years = 10 * YEAR
    three_years = 3 * YEAR
    sub_ca = name(*GOVERNMENT, ('common_name', 'Test Subordinate CA'))
    company_sub_ca = name(*COMPANY, ('common_name', 'Test Subordinate CA'))
    government_responder = name(*GOVERNMENT, ('common_name', 'Test OCSP Responder'))
    company_responder = name(*COMPANY, ('common_name', 'Test OCSP Responder'))
    person = name(*COMPANY, ('common_name', 'Test Subscriber'))
    card = name(*COMPANY, ('serial_number', UUID))
    issuance_system = name(*COMPANY, ('common_name', 'Test Card Management System'))

    # Common Policy 2.2, worksheet 1
    yield 'common-01-self-signed-pass', make(
        GOVERNMENT_CA, GOVERNMENT_CA, ten_years, self_signed_extensions(), 'rsa4096', signature='sha384',
        self_signed=True)
    yield 'common-01-self-signed-fail', make(
        GOVERNMENT_CA, GOVERNMENT_CA, ten_years, self_signed_extensions(
            basic_constraints=NON_CRITICAL_CA, subject_information_access=None), 'rsa1024', self_signed=True)

    # worksheet 2
    yield 'common-02-self-issued-pass', make(
        GOVERNMENT_CA, GOVERNMENT_CA, ten_years, ca_extensions(COMMON_POLICY), 'rsa3072')
    yield 'common-02-self-issued-fail', make(
        sub_ca, GOVERNMENT_CA, ten_years, ca_extensions(
            COMMON_POLICY, authority_key_identifier=None, crl_distribution_points=None), 'rsa3072')

    # worksheet 3
    yield 'common-03-cross-pass', make(
        sub_ca, GOVERNMENT_CA, ten_years, cross_extensions(COMMON_POLICY), 'rsa3072')
    yield 'common-03-cross-fail', make(
        sub_ca, GOVERNMENT_CA, ten_years, cross_extensions(
            COMMON_POLICY, policy_mappings=None, policy_constraints=None,
            authority_information_access=x509.AuthorityInfoAccessSyntax(
                access(('ca_issuers', P7C.replace('http:', 'https:'))))), 'rsa3072')

    # worksheet 4
    yield 'common-04-intermediate-pass', make(
        sub_ca, GOVERNMENT_CA, ten_years, ca_extensions(
            COMMON_POLICY, basic_constraints=(x509.BasicConstraints({'ca': True, 'path_len_constraint': 0}), True)),
        'p384', signature='sha384')
    yield 'common-04-intermediate-fail', make(
        sub_ca, GOVERNMENT_CA, ten_years, ca_extensions(
            COMPANY_POLICY, key_usage=(key_usage('key_cert_sign'), True),
            crl_distribution_points=crl_dp(LDAP_CRL, CRL)), 'rsa3072')

    # worksheet 13
    yield 'common-13-delegated-ocsp-pass', make(
        government_responder, GOVERNMENT_CA, 120, ocsp_extensions(COMMON_HARDWARE))
    yield 'common-13-delegated-ocsp-fail', make(
        government_responder, GOVERNMENT_CA, YEAR, ocsp_extensions(
            COMMON_HARDWARE, ocsp_no_check=None, extended_key_usage=(eku(OCSP_SIGNING, CLIENT_AUTH), True)))

    # FBCA 2.0, worksheet 1
    yield 'fbca-01-self-signed-pass', make(
        COMPANY_CA, COMPANY_CA, ten_years, self_signed_extensions(), 'rsa4096', signature='sha384', self_signed=True)
    yield 'fbca-01-self-signed-fail', make(
        COMPANY_CA, COMPANY_CA, ten_years, self_signed_extensions(
            key_identifier=None, key_usage=(key_usage('key_cert_sign'), True)),
        'rsa3072', signature='sha1', self_signed=True)

    # worksheet 2
    yield 'fbca-02-self-issued-pass', make(
        COMPANY_CA, COMPANY_CA, ten_years, ca_extensions(FBCA_MEDIUM), 'rsa3072')
    yield 'fbca-02-self-issued-fail', make(
        company_sub_ca, COMPANY_CA, ten_years, ca_extensions(
            FBCA_MEDIUM, certificate_policies=None, crl_distribution_points=crl_dp(LDAP_CRL)), 'rsa3072')

    # worksheet 3
    yield 'fbca-03-cross-pass', make(
        company_sub_ca, COMPANY_CA, ten_years, cross_extensions(FBCA_MEDIUM), 'rsa3072')
    yield 'fbca-03-cross-fail', make(
        company_sub_ca, COMPANY_CA, ten_years, cross_extensions(
            FBCA_MEDIUM, authority_information_access=None, basic_constraints=NON_CRITICAL_CA,
            inhibit_any_policy=x509.Integer(0)), 'rsa3072')

    # worksheet 4
    yield 'fbca-04-intermediate-pass', make(
        company_sub_ca, COMPANY_CA, ten_years, ca_extensions(FBCA_MEDIUM), 'p384', signature='sha384')
    yield 'fbca-04-intermediate-fail', make(
        company_sub_ca, COMPANY_CA, ten_years, ca_extensions(
            FBCA_MEDIUM, subject_information_access=None, policy_mappings=mappings((FBCA_MEDIUM, COMPANY_POLICY)),
            policy_constraints=(x509.PolicyConstraints({'require_explicit_policy': 0}), True)), 'rsa3072')

    # worksheet 5
    signing = 'digital_signature', 'non_repudiation'
    yield 'fbca-05-signature-pass', make(
        person, COMPANY_CA, three_years, subscriber_extensions(
            FBCA_MEDIUM_HARDWARE, signing, [EMAIL_PROTECTION], subject_alt_name=EMAIL), 'p256')
    yield 'fbca-05-signature-fail', make(
        person, COMPANY_CA, three_years, subscriber_extensions(
            FBCA_MEDIUM_HARDWARE, signing + ('key_encipherment',), [EMAIL_PROTECTION, ANY_EKU], subject_alt_name=EMAIL,
            crl_distribution_points=None))

    # worksheet 6
    yield 'fbca-06-key-management-pass', make(
        person, COMPANY_CA, three_years, subscriber_extensions(
            FBCA_MEDIUM_HARDWARE, ['key_encipherment'], [EMAIL_PROTECTION], subject_alt_name=EMAIL))
    yield 'fbca-06-key-management-fail', make(
        person, COMPANY_CA, three_years, subscriber_extensions(
            FBCA_MEDIUM_HARDWARE, ['key_encipherment', 'digital_signature'], [], extended_key_usage=None,
            subject_alt_name=EMAIL, certificate_policies=(policies(FBCA_MEDIUM_HARDWARE), True)))

    # worksheet 9
    login = [SMART_CARD_LOGON, CLIENT_AUTH]
    yield 'fbca-09-pivi-authentication-pass', make(
        person, COMPANY_CA, three_years, subscriber_extensions(
            PIVI_HARDWARE, ['digital_signature'], login, subject_alt_name=CARD_UUID))
    yield 'fbca-09-pivi-authentication-fail', make(
        person, COMPANY_CA, three_years, subscriber_extensions(
            PIVI_HARDWARE, ['digital_signature'], login + [ANY_EKU], authority_information_access=AIA))

    # worksheet 10
    yield 'fbca-10-pivi-card-authentication-pass', make(
        card, COMPANY_CA, three_years, subscriber_extensions(
            PIVI_CARD_AUTH, ['digital_signature'], [PIV_CARD_AUTH_EKU], True, subject_alt_name=CARD_UUID))
    yield 'fbca-10-pivi-card-authentication-fail', make(
        person, COMPANY_CA, three_years, subscriber_extensions(
            PIVI_CARD_AUTH, ['digital_signature'], [PIV_CARD_AUTH_EKU], False, subject_alt_name=EMAIL))

    # worksheet 11
    yield 'fbca-11-pivi-content-signing-pass', make(
        issuance_system, COMPANY_CA, three_years, subscriber_extensions(
            PIVI_CONTENT_SIGNING, ['digital_signature'], [PIVI_CONTENT_SIGNING_EKU], True))
    yield 'fbca-11-pivi-content-signing-fail', make(
        issuance_system, COMPANY_CA, three_years, subscriber_extensions(
            PIVI_CONTENT_SIGNING, ['key_encipherment'], [EMAIL_PROTECTION], True,
            authority_information_access=AIA))

    # worksheet 13
    yield 'fbca-13-delegated-ocsp-pass', make(
        company_responder, COMPANY_CA, 120, ocsp_extensions(FBCA_MEDIUM_HARDWARE))
    yield 'fbca-13-delegated-ocsp-fail', make(
        company_responder, COMPANY_CA, YEAR, ocsp_extensions(
            FBCA_MEDIUM_HARDWARE, ocsp_no_check=None, authority_information_access=AIA_WITH_OCSP))


if __name__ == '__main__':
    OUTPUT_DIR.mkdir(exist_ok=True)
    for file_name, certificate in samples():
        (OUTPUT_DIR / (file_name + '.cer')).write_bytes(certificate.dump())
