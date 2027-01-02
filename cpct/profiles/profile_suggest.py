from fpkilint.cert_utils import get_extension_and_criticality
from fpkilint.certificate_policies import policies_display_map, test_policy_to_production_map

_COMMON_POLICY_OIDS = {
    "2.16.840.1.101.3.2.1.3.6",
    "2.16.840.1.101.3.2.1.3.7",
    "2.16.840.1.101.3.2.1.3.8",
    "2.16.840.1.101.3.2.1.3.13",
    "2.16.840.1.101.3.2.1.3.16",
    "2.16.840.1.101.3.2.1.3.17",
    "2.16.840.1.101.3.2.1.3.36",
    "2.16.840.1.101.3.2.1.3.39",
    "2.16.840.1.101.3.2.1.3.40",
    "2.16.840.1.101.3.2.1.3.41",
    "2.16.840.1.101.3.2.1.3.43",
    "2.16.840.1.101.3.2.1.3.45",
    "2.16.840.1.101.3.2.1.3.46",
    "2.16.840.1.101.3.2.1.3.47",
}

_COMMON_PIVI_OIDS = {
    "2.16.840.1.101.3.2.1.3.45",
    "2.16.840.1.101.3.2.1.3.46",
    "2.16.840.1.101.3.2.1.3.47",
}

_FBCA_POLICY_OIDS = {
    "2.16.840.1.101.3.2.1.3.1",
    "2.16.840.1.101.3.2.1.3.2",
    "2.16.840.1.101.3.2.1.3.3",
    "2.16.840.1.101.3.2.1.3.4",
    "2.16.840.1.101.3.2.1.3.12",
    "2.16.840.1.101.3.2.1.3.14",
    "2.16.840.1.101.3.2.1.3.15",
    "2.16.840.1.101.3.2.1.3.18",
    "2.16.840.1.101.3.2.1.3.19",
    "2.16.840.1.101.3.2.1.3.20",
    "2.16.840.1.101.3.2.1.3.24",
    "2.16.840.1.101.3.2.1.3.25",
    "2.16.840.1.101.3.2.1.3.37",
    "2.16.840.1.101.3.2.1.3.38",
}

_FBCA_DEVICE_OIDS = {
    "2.16.840.1.101.3.2.1.3.37",
    "2.16.840.1.101.3.2.1.3.38",
}

_CONTENT_SIGNING_EKU_OIDS = {
    "2.16.840.1.101.3.6.7",
    "2.16.840.1.101.3.8.7",
}

_ML_KEM_OIDS = {
    "2.16.840.1.101.3.4.4.1",
    "2.16.840.1.101.3.4.4.2",
    "2.16.840.1.101.3.4.4.3",
}


def _find_profile_index(profiles_data, name_substring):
    for idx, prof in enumerate(profiles_data.get("profiles", [])):
        if name_substring.lower() in prof.get("name", "").lower():
            return idx
    return 0


def _find_cert_type_index(cert_types, candidate_names):
    for name in candidate_names:
        for idx, ct in enumerate(cert_types):
            if ct.get("cert_type", "").lower() == name.lower():
                return idx
    for name in candidate_names:
        for idx, ct in enumerate(cert_types):
            if name.lower() in ct.get("cert_type", "").lower():
                return idx
    return 0


def _get_policy_oids(tbs):
    cp_ext, _ = get_extension_and_criticality(tbs, "2.5.29.32")
    if cp_ext is None:
        return set()
    try:
        raw_oids = {p["policy_identifier"].dotted for p in cp_ext["extn_value"].parsed}
        return {test_policy_to_production_map.get(oid, oid) for oid in raw_oids}
    except Exception:
        return set()


def _has_issuer_pivi_policy(policy_oids):
    """PIV-I issuers outside the Common Policy use their own OIDs, for example IGC PIV-I Hardware Identity"""
    names = [policies_display_map.get(oid, "").lower() for oid in policy_oids - _COMMON_POLICY_OIDS]
    return any("pivi" in name or "piv-i" in name for name in names)


def _get_key_usage(tbs):
    ku_ext, _ = get_extension_and_criticality(tbs, "2.5.29.15")
    if ku_ext is None:
        return set()
    try:
        return set(ku_ext["extn_value"].parsed.native)
    except Exception:
        return set()


def _get_eku_oids(tbs):
    eku_ext, _ = get_extension_and_criticality(tbs, "2.5.29.37")
    if eku_ext is None:
        return set()
    try:
        return {kp.dotted for kp in eku_ext["extn_value"].parsed}
    except Exception:
        return set()


def suggest_profile(cert, profiles_data):
    """Return a best-guess (profile_idx, version_idx, type_idx, reason) for cert."""
    tbs = cert["tbs_certificate"]
    policy_oids = _get_policy_oids(tbs)

    bc_ext, _ = get_extension_and_criticality(tbs, "2.5.29.19")
    is_ca = bool(bc_ext is not None and bc_ext["extn_value"].parsed["ca"].native)
    eku_oids = _get_eku_oids(tbs)

    if policy_oids & _COMMON_POLICY_OIDS:
        profile_idx = _find_profile_index(profiles_data, "Common Policy")
    elif policy_oids & _FBCA_POLICY_OIDS or _has_issuer_pivi_policy(policy_oids):
        profile_idx = _find_profile_index(profiles_data, "Federal PKI")
    elif not is_ca and "2.16.840.1.101.3.8.7" in eku_oids:
        profile_idx = _find_profile_index(profiles_data, "Federal PKI")
    else:
        profile_idx = 0

    version_idx = 0
    cert_types = profiles_data["profiles"][profile_idx]["versions"][version_idx]["cert_types"]

    if is_ca:
        is_self_issued = tbs["issuer"].dump() == tbs["subject"].dump()
        if is_self_issued:
            aki_ext, _ = get_extension_and_criticality(tbs, "2.5.29.35")
            ski_ext, _ = get_extension_and_criticality(tbs, "2.5.29.14")
            aki_kid = (
                aki_ext["extn_value"].parsed["key_identifier"].contents
                if (aki_ext is not None and aki_ext["extn_value"].parsed["key_identifier"])
                else None
            )
            ski_kid = ski_ext["extn_value"].parsed.contents if ski_ext is not None else None
            if aki_kid is None or (ski_kid is not None and aki_kid == ski_kid):
                candidates = ["Self-Signed (Root)", "Self Signed CA", "Self Signed"]
                reason = "CA=true, self-issued with matching or absent AKI/SKI"
            else:
                candidates = ["Self-Issued CA", "CA Key Rollover", "Self-Signed (Root)"]
                reason = "CA=true, self-issued with distinct AKI and SKI"
        else:
            pm_ext, _ = get_extension_and_criticality(tbs, "2.5.29.33")
            subj_str = str(tbs["subject"].native).lower()
            # cross and intermediate CA certificates may both have name constraints
            if pm_ext is not None or "bridge" in subj_str:
                candidates = ["Cross Certificate"]
                reason = "CA=true, non-self-issued with bridge/policyMappings"
            else:
                candidates = ["Intermediate CA", "Cross Certificate"]
                reason = "CA=true, non-self-issued"
    else:
        key_usage = _get_key_usage(tbs)
        spki_oid = tbs["subject_public_key_info"]["algorithm"]["algorithm"].dotted
        is_common_pivi = bool(policy_oids & _COMMON_PIVI_OIDS)
        # the FBCA profile called Authentication is for PIV-I
        if policy_oids & _FBCA_POLICY_OIDS and not _has_issuer_pivi_policy(policy_oids):
            authentication = ["Authentication (Non-PIV-I)", "Authentication"]
        else:
            authentication = ["Authentication"]

        if "1.3.6.1.5.5.7.3.9" in eku_oids:
            candidates = ["Delegated OCSP Responder", "Delegated OCSP"]
            reason = "EKU includes id-kp-OCSPSigning"
        elif "2.16.840.1.101.3.6.8" in eku_oids:
            if is_common_pivi:
                candidates = ["Common PIV-I Card Auth", "PIV Card Authentication", "Card Authentication"]
            else:
                candidates = ["PIV Card Authentication", "Card Authentication"]
            reason = "EKU includes id-PIV-cardAuth"
        elif eku_oids & _CONTENT_SIGNING_EKU_OIDS:
            if is_common_pivi:
                candidates = ["Common PIV-I Content Signing", "PIV Content Signing", "Content Signing"]
            elif "2.16.840.1.101.3.8.7" in eku_oids and not (policy_oids & _COMMON_POLICY_OIDS):
                candidates = ["Content Signing", "PIV Content Signing"]
            else:
                candidates = ["PIV Content Signing", "Content Signing"]
            reason = "EKU includes PIV/PIV-I content signing"
        elif "1.3.6.1.4.1.311.20.2.2" in eku_oids:
            if "2.16.840.1.101.3.2.1.3.40" in policy_oids or "2.16.840.1.101.3.2.1.3.41" in policy_oids:
                candidates = ["Derived PIV Auth", "PIV Authentication", "Authentication"]
                reason = "EKU includes smartcard logon with derived PIV policy OID"
            elif is_common_pivi:
                candidates = ["Common PIV-I Authentication", "PIV Authentication", "Authentication"]
                reason = "EKU includes smartcard logon with Common PIV-I policy OID"
            elif "2.16.840.1.101.3.2.1.3.7" in policy_oids and "2.16.840.1.101.3.2.1.3.13" not in policy_oids:
                candidates = ["Authentication", "PIV Authentication"]
                reason = "EKU includes smartcard logon with Common hardware policy OID (.3.7)"
            else:
                candidates = ["PIV Authentication"] + authentication
                reason = "EKU includes smartcard logon"
        elif "2.16.840.1.101.3.2.1.3.40" in policy_oids or "2.16.840.1.101.3.2.1.3.41" in policy_oids:
            candidates = ["Derived PIV Auth", "PIV Authentication", "Authentication"]
            reason = "Certificate policy indicates derived PIV authentication"
        elif "2.16.840.1.101.3.2.1.3.13" in policy_oids:
            candidates = ["PIV Authentication", "Authentication"]
            reason = "Certificate policy indicates PIV authentication"
        elif "2.16.840.1.101.3.2.1.3.17" in policy_oids:
            candidates = ["PIV Card Authentication", "Card Authentication"]
            reason = "Certificate policy indicates PIV card authentication"
        elif "2.16.840.1.101.3.2.1.3.39" in policy_oids:
            candidates = ["PIV Content Signing", "Content Signing"]
            reason = "Certificate policy indicates PIV content signing"
        elif "2.16.840.1.101.3.2.1.3.8" in policy_oids or "2.16.840.1.101.3.2.1.3.36" in policy_oids:
            candidates = ["Device"]
            reason = "Certificate policy indicates Common device"
        elif "2.16.840.1.101.3.2.1.3.46" in policy_oids or "2.16.840.1.101.3.2.1.3.19" in policy_oids:
            candidates = ["Common PIV-I Card Auth", "Card Authentication"]
            reason = "Certificate policy indicates PIV-I card authentication"
        elif "2.16.840.1.101.3.2.1.3.47" in policy_oids or "2.16.840.1.101.3.2.1.3.20" in policy_oids:
            candidates = ["Common PIV-I Content Signing", "Content Signing"]
            reason = "Certificate policy indicates PIV-I content signing"
        elif "2.16.840.1.101.3.2.1.3.45" in policy_oids or "2.16.840.1.101.3.2.1.3.18" in policy_oids:
            candidates = ["Common PIV-I Authentication", "Authentication"]
            reason = "Certificate policy indicates PIV-I authentication"
        elif policy_oids & _FBCA_DEVICE_OIDS:
            candidates = ["Device"] + authentication
            reason = "Certificate policy indicates FBCA device"
        elif spki_oid in _ML_KEM_OIDS or (
            ("key_encipherment" in key_usage or "key_agreement" in key_usage)
            and "digital_signature" not in key_usage
        ):
            candidates = ["Key Management"]
            reason = "KeyUsage/SPKI indicates key management"
        elif "non_repudiation" in key_usage:
            candidates = ["Signature", "End Entity Signature"]
            reason = "KeyUsage includes nonRepudiation"
        elif "digital_signature" in key_usage:
            candidates = authentication + ["Signature", "End Entity Signature"]
            reason = "KeyUsage includes digitalSignature"
        else:
            candidates = ["Signature", "End Entity Signature"]
            reason = "Default end-entity profile"

    type_idx = _find_cert_type_index(cert_types, candidates)
    return profile_idx, version_idx, type_idx, reason
