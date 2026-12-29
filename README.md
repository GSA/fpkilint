## FPKI Certificate Linter (`fpkilint`)

`fpkilint` analyzes X.509 certificates for conformance against Federal PKI (FPKI) certificate profiles—including Common Policy SSP, Federal Bridge (FBCA), PIV-I, and draft PQC (`ML-DSA` / `ML-KEM`) profiles—using `pyasn1` and `cryptography`.

[Example output](docs/sample.md)

Reference profiles are based on documents published on the [Federal Public Key Infrastructure (FPKI) web page](https://www.idmanagement.gov/fpki/).

## Quick Start

The supported runtime is the container image built by `Dockerfile`. Host Windows and macOS binaries are not part of this fork.

### Run with Docker

Pre-built container images are published to GitHub Container Registry:

```bash
docker pull ghcr.io/grandamp/fpkilint:latest
```

Start the FastAPI Web UI and REST API server:

```bash
docker run --rm -d -p 8000:8000 --name fpkilint ghcr.io/grandamp/fpkilint:latest
```

- Web UI: `http://127.0.0.1:8000/`
- Swagger / OpenAPI docs: `http://127.0.0.1:8000/docs`
- Lint a certificate via the REST API:

```bash
curl -F 'profile=0' -F 'version=0' -F 'type=0' -F 'file=@testdata/certs/pqc/ml_dsa_87.cer' http://127.0.0.1:8000/api/lint
```

To host behind a reverse proxy subpath (for example, `https://keysupport.net/fpkilint`), set `ROOT_PATH`:

```bash
docker run --rm -d -p 8000:8000 -e ROOT_PATH=/fpkilint --name fpkilint ghcr.io/grandamp/fpkilint:latest
```

To build the image locally from source:

```bash
git clone https://github.com/grandamp/fpkilint.git
cd fpkilint
docker build -t fpkilint:latest .
docker run --rm -p 8000:8000 fpkilint:latest
```

DER display shells out to `der2ascii` from [google/der-ascii](https://github.com/google/der-ascii). The image compiles the ref in `cpct/fpkilint/der2ascii.ref` (`v0.12.0`). Do not commit a `der2ascii` binary.

### Lint from Python inside the image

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

### Running Tests

```bash
cd fpkilint/cpct
python -m unittest discover -s profiles
```

## Reference Documents

#### Common Policy Framework
- [Certificate Policy for the Federal PKI Common Policy Framework (FCPF)](https://www.idmanagement.gov/docs/fpki-x509-cert-policy-common.pdf)
- [X.509 Certificate and CRL Extensions Profile for the Shared Service Provider (SSP) Program](https://www.idmanagement.gov/docs/fpki-x509-cert-profile-common.pdf)
- [Draft Common PQC Certificate and CRL Profiles](https://www.idmanagement.gov/docs/fpki-x509-cert-profile-common-pqc.pdf)

#### Federal Bridge
- [X.509 Certificate and CRL Extensions Profile](https://www.idmanagement.gov/docs/fpki-x509-cert-profiles-fbca.pdf)
- [X.509 Certificate and CRL Extensions Profile for Personal Identity Verification Interoperable (PIV-I) Credentials](https://www.idmanagement.gov/docs/fpki-x509-cert-profiles-pivi.pdf)
- [Draft FBCA PQC Certificate and CRL Profiles](https://www.idmanagement.gov/docs/fpki-x509-cert-profile-fbca-pqc.pdf)
