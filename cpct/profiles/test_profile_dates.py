# Run from the cpct directory: python -m unittest profiles.test_profile_dates
import json
import unittest

from fpkilint import PROFILE_CATALOG_PATH, PROFILES_DIR

# From the cover of each document on idmanagement.gov
PUBLISHED = {
    ('Common Policy SSP Program', '2.4'): '8/4/2025',
    ('Common Policy SSP Program', '2.2'): '9/30/2022',
    ('Common Policy SSP Program', '2.1'): '2/1/2021',
    ('Common Policy SSP Program', '2.0'): '9/1/2020',
    ('Common Policy SSP Program', '1.9'): '5/9/2018',
    ('Common Policy SSP Program', '1.8'): '7/17/2017',
    ('Federal PKI / Federal Bridge', '2.0'): '10/18/2022',
    ('Federal PKI / Federal Bridge', '1.9'): '5/10/2018',
}


class ProfileDateTests(unittest.TestCase):
    """https://github.com/GSA/fpkilint/issues/33"""

    def setUp(self):
        self.profiles = json.loads(PROFILE_CATALOG_PATH.read_text())['profiles']

    def test_menu_dates_match_the_published_documents(self):
        menu = {(p['name'], v['version']): v['date'] for p in self.profiles for v in p['versions']}
        self.assertEqual({key: menu[key] for key in PUBLISHED}, PUBLISHED)

    def test_every_profile_has_the_same_version_and_date_as_the_menu(self):
        for profile in self.profiles:
            for version in profile['versions']:
                for cert_type in version['cert_types']:
                    with self.subTest(cert_type['template']):
                        entries = json.loads((PROFILES_DIR / cert_type['template']).read_text())
                        info = {e['Item']: e['Value'] for e in entries if e['Section'] == 'profile'}
                        self.assertEqual((info['version'], info['date']), (version['version'], version['date']))
