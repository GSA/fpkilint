## Sample Certificates for Profiles

One passing and one failing certificate for each of these profiles, used by `cpct/profiles/test_sample_certificates.py`:

- Common Policy 2.2: the four CA profiles and delegated OCSP
- FBCA 2.0: every profile in this repository

The number in each file name is the worksheet in the published profile document: [Common 2.2](https://www.idmanagement.gov/docs/archived/fpki-common-profile-22.pdf) or [FBCA 2.0](https://www.idmanagement.gov/docs/fpki-x509-cert-profiles-fbca.pdf). Each failing certificate breaks requirements in three fields of that worksheet.

These are made-up certificates. They contain no real people, cards or organizations' keys, and nothing trusts them. `testdata/make_profile_certs.py` generated them with throwaway keys that were not saved.
