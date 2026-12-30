## Certificate Profile Conformance Tool (CPCT)

CPCT is capable of analyzing a certificate’s conformance to a pre-defined certificate profile. User input consists of a certificate and a profile selection. After processing the certificate, CPCT outputs a table similar in formatting to the certificate format tables often included in Certificate Profile documents, but including additional analysis content indicating PASS or specific text describing the non-conformance.

[Example output](https://github.com/GSA/fpkilint/blob/dev/docs/sample.md)

The tool is capable of analyzing certificates for conformance with the FPKI profiles described in the documents available on the [Federal Public Key Infrastructure (FPKI) web page](https://playbooks.idmanagement.gov/fpki/)

#### Running the CPCT Application

CPCT runs on your own computer with [Docker Desktop](https://www.docker.com).

1. Install and start Docker Desktop.
2. Download **Source code (zip)** from the [latest release](https://github.com/GSA/fpkilint/releases/latest) and extract it.
3. Run `start.bat` on Windows, or `./start.sh` on Mac or Linux.
4. Open http://127.0.0.1:8000 in your browser.

To update, download the latest version and run the same script again. To stop CPCT, run `docker compose down` in the same folder.

If port 8000 is already in use, an older CPCT container may still be running. Stop it in Docker Desktop first.

#### Using fpkilint from Python

The checks can be installed without the web application:

```shell
pip install "git+https://github.com/GSA/fpkilint.git"
```

#### Common Policy Framework
[Certificate Policy for the Federal PKI Common Policy Framework (FCPF)](https://www.idmanagement.gov/docs/fpki-x509-cert-policy-common.pdf)

[X.509 Certificate and CRL Extensions Profile for the Shared Service Provider (SSP) Program](https://www.idmanagement.gov/docs/fpki-x509-cert-profile-common.pdf)

#### Federal Bridge
[X.509 Certificate and CRL Extensions Profile](https://www.idmanagement.gov/docs/fpki-x509-cert-profiles-fbca.pdf)

[X.509 Certificate and CRL Extensions Profile for Personal Identity Verification Interoperable (PIV-I) Credentials](https://www.idmanagement.gov/docs/fpki-x509-cert-profiles-pivi.pdf)

