"""Run one certificate against every profile, using the installed fpkilint package rather than the source tree."""
import json
from pathlib import Path

import fpkilint
from fpkilint.binary_utils import der2ascii
from fpkilint.cert_utils import parse_certificate
from fpkilint.html_output import analyze_certificate

assert 'site-packages' in fpkilint.__file__, fpkilint.__file__
assert der2ascii(b'\x05\x00').strip() == 'NULL {}'  # the bundled program, not the Python fallback

cert = parse_certificate((Path(__file__).parent / 'certs' / 'parse_cert_binary.cer').read_bytes())
catalog = json.loads(fpkilint.PROFILE_CATALOG_PATH.read_text())
templates = [t['template'] for p in catalog['profiles'] for v in p['versions'] for t in v['cert_types']]
for template in templates:
    assert analyze_certificate(cert, template)[0], template
print('{} profiles checked'.format(len(templates)))
