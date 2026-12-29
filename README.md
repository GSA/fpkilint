## Certificate Profile Conformance Tool (CPCT)

CPCT is capable of analyzing a certificate’s conformance to a pre-defined certificate profile. User input consists of a certificate and a profile selection. After processing the certificate, CPCT outputs a table similar in formatting to the certificate format tables often included in Certificate Profile documents, but including additional analysis content indicating PASS or specific text describing the non-conformance.

[Example output](docs/sample.md)

The tool is capable of analyzing certificates for conformance with the FPKI profiles described in the documents available on the [Federal Public Key Infrastructure (FPKI) web page](https://www.idmanagement.gov/fpki/).

## Quick Start

CPCT can be used either directly from Python (for batch linting / CI) or via the local Django web interface.

### Prerequisites

```bash
git clone https://github.com/GSA/fpkilint.git
cd fpkilint/cpct
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

On Linux/macOS, ensure the bundled `der2ascii` helper is executable:

```bash
chmod +x fpkilint/der2ascii
```

### Option 1: Lint a Certificate from Python (CLI / Batch)

From the `cpct/` directory (only `asn1crypto` is required):

```python
import json
from fpkilint.cert_utils import parse_certificate
from fpkilint.profile_conformance import check_cert_conformance

with open("../testdata/certs/parse_cert_binary.cer", "rb") as f:
    cert = parse_certificate(f.read())

with open("fpkilint/profiles/common-ssp/2.2/ssp-08-ee-signature.json") as f:
    profile = json.load(f)

rows, errors, warnings = check_cert_conformance(cert, profile)
for field, row in rows.items():
    if row.analysis:
        print(f"{field}: {row.analysis.strip()}")
```

### Option 2: Run the Local Web UI

```bash
cd fpkilint/cpct
python manage.py runserver
```

Then open `http://127.0.0.1:8000/` in your browser.

> **Note (Linux/macOS):** `cpct/cpct/settings.py` currently sets `DEBUG = False` and `ALLOWED_HOSTS = ['cpct.app.cloud.gov', 'cpct.cfapps.io']` on non-Windows platforms. For local use on Linux or macOS, update `DEBUG = True` and `ALLOWED_HOSTS = ['127.0.0.1', 'localhost']` in `cpct/cpct/settings.py` before starting `runserver`.

### Running Tests

```bash
cd fpkilint/cpct
python -m unittest discover -s profiles
```

## Reference Documents

#### Common Policy Framework
- [Certificate Policy for the Federal PKI Common Policy Framework (FCPF)](https://www.idmanagement.gov/docs/fpki-x509-cert-policy-common.pdf)
- [X.509 Certificate and CRL Extensions Profile for the Shared Service Provider (SSP) Program](https://www.idmanagement.gov/docs/fpki-x509-cert-profile-common.pdf)

#### Federal Bridge
- [X.509 Certificate and CRL Extensions Profile](https://www.idmanagement.gov/docs/fpki-x509-cert-profiles-fbca.pdf)
- [X.509 Certificate and CRL Extensions Profile for Personal Identity Verification Interoperable (PIV-I) Credentials](https://www.idmanagement.gov/docs/fpki-x509-cert-profiles-pivi.pdf)
