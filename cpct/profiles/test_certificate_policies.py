# Run from the cpct directory: python -m unittest profiles.test_certificate_policies
import unittest

from fpkilint.certificate_policies import policies_display_map


class CertificatePoliciesDisplayMapTests(unittest.TestCase):
    def test_no_whitespace_in_policy_oid_keys(self):
        for oid in policies_display_map:
            self.assertEqual(oid, oid.strip())
            self.assertNotIn(' ', oid, f'Unexpected space in OID key: {oid!r}')

    def test_added_fpki_and_partner_oids_mapped(self):
        expected = {
            '2.16.840.1.101.3.2.1.3.45': 'id-fpki-common-pivi-authentication',
            '2.16.840.1.101.3.2.1.3.46': 'id-fpki-common-pivi-cardAuth',
            '2.16.840.1.101.3.2.1.3.47': 'id-fpki-common-pivi-contentSigning',
            '2.16.840.1.101.2.1.11.59': 'id-US-dod-admin',
            '2.16.840.1.101.3.2.1.12.11': 'id-eca-medium-sha384',
            '2.16.840.1.101.3.2.1.12.12': 'id-eca-medium-token-sha384',
            '2.16.840.1.101.3.2.1.12.13': 'id-eca-medium-device-sha384',
            '2.16.840.1.101.3.2.1.12.14': 'id-eca-medium-hardware-sha384',
            '2.16.840.1.101.3.2.1.12.15': 'id-eca-medium-device-hardware-sha384',
            '2.16.840.1.101.3.2.1.12.16': 'id-eca-medium-device-hardware-sha256',
            '2.16.840.1.101.3.6.7': 'id-PIV-content-signing',
            '2.16.840.1.113839.0.100.18.3': 'IGC PIV-I Identity',
            '2.16.840.1.114027.200.3.10.7.10': 'id-emspki-nfssp-contentsigning',
            '2.16.840.1.114027.200.3.10.7.11': 'id-emspki-nfssp-cardauth',
            '2.16.840.1.114027.200.3.10.7.12': 'id-emspki-nfssp-derived-credential',
            '2.16.840.1.114027.200.3.10.7.14': 'id-emspki-nfssp-medium-CBP',
            '2.16.840.1.114027.200.3.10.7.15': 'id-emspki-nfssp-mediumHW-CBP',
            '1.3.6.1.4.1.26769.10.1.12': 'id-raytheon-SHA2-mediumHardware',
            '1.3.6.1.4.1.26769.10.1.13': 'id-raytheon-SHA2-mediumSoftware',
            '1.3.6.1.4.1.26769.10.1.14': 'id-raytheon-SHA2-mediumCBPHardware',
            '1.3.6.1.4.1.26769.10.1.15': 'id-raytheon-SHA2-mediumCBPSoftware',
            '1.3.6.1.4.1.26769.10.1.18': 'id-raytheon-SHA2-medium-device-Hardware',
            '1.3.6.1.4.1.26769.10.1.19': 'id-raytheon-SHA2-medium-device-Software',
            '1.3.6.1.4.1.16334.509.2.13': 'northrop-mediumSoftware-384',
            '1.3.6.1.4.1.16334.509.2.14': 'northrop-mediumHardware-384',
            '1.3.6.1.4.1.24019.1.1.1.116': 'TEST CertiPath medium-device-software',
            '1.3.6.1.4.1.24019.1.1.1.117': 'TEST CertiPath medium-device-hardware',
            '1.3.6.1.4.1.3922.1.2.1.3': 'TEST id-orc-nfissp-certpolicy-mediumAssurance',
            '1.3.6.1.4.1.3922.1.2.1.12': 'TEST id-orc-nfissp-certpolicy-mediumhardware',
            '1.3.6.1.4.1.3922.1.2.1.18': 'TEST id-orc-nfissp-certpolicy-pivi-hardware',
            '1.3.6.1.4.1.3922.1.2.1.19': 'TEST id-orc-nfissp-certpolicy-pivi-cardAuth',
            '1.3.6.1.4.1.3922.1.2.1.20': 'TEST id-orc-nfissp-certpolicy-pivi-contentSigning',
            '1.3.6.1.4.1.3922.1.2.1.37': 'TEST id-orc-nfissp-certpolicy-mediumDevice',
            '1.3.6.1.4.1.3922.1.2.1.38': 'TEST id-orc-nfissp-certpolicy-mediumDeviceHardware',
        }
        for oid, label in expected.items():
            self.assertEqual(policies_display_map.get(oid), label)
