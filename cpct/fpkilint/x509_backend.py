import base64
import datetime
import hashlib
import ipaddress

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key
from pyasn1.codec.der import decoder, encoder
from pyasn1.error import PyAsn1Error
from pyasn1.type import char, univ, useful
from pyasn1_modules import rfc5280


class AbstractString:
    def __init__(self, asn1_obj):
        self._obj = asn1_obj

    @property
    def native(self):
        return str(self._obj)

    @property
    def contents(self):
        return self._obj.asOctets()

    def dump(self):
        return encoder.encode(self._obj)

    def __str__(self):
        return self.native

    def __repr__(self):
        return f"{type(self).__name__}({self.native!r})"


class PrintableString(AbstractString):
    pass


class UTF8String(AbstractString):
    pass


class IA5String(AbstractString):
    pass


class BMPString(AbstractString):
    pass


class VisibleString(AbstractString):
    pass


class TeletexString(AbstractString):
    pass


class UniversalString(AbstractString):
    pass


class GeneralString(AbstractString):
    pass


class NumericString(AbstractString):
    pass


_STRING_CLASS_MAP = {
    char.PrintableString: PrintableString,
    char.UTF8String: UTF8String,
    char.IA5String: IA5String,
    char.BMPString: BMPString,
    char.VisibleString: VisibleString,
    char.TeletexString: TeletexString,
    char.T61String: TeletexString,
    char.UniversalString: UniversalString,
    char.GeneralString: GeneralString,
    char.NumericString: NumericString,
}


def _wrap_asn1_string(obj):
    for pyasn1_cls, wrapper_cls in _STRING_CLASS_MAP.items():
        if isinstance(obj, pyasn1_cls):
            return wrapper_cls(obj)
    if isinstance(obj, char.AbstractCharacterString):
        return AbstractString(obj)
    return None


class _VoidType:
    def __bool__(self):
        return False

    @property
    def native(self):
        return None


VOID = _VoidType()


class OctetString:
    def __init__(self, raw_bytes):
        self._bytes = bytes(raw_bytes)

    @property
    def native(self):
        return self._bytes

    @property
    def contents(self):
        return self._bytes

    def dump(self):
        return encoder.encode(univ.OctetString(self._bytes))

    def __bool__(self):
        return len(self._bytes) > 0


class Integer:
    def __init__(self, val):
        self._val = int(val)

    def __int__(self):
        return self._val

    @property
    def native(self):
        return self._val

    @property
    def contents(self):
        return encoder.encode(univ.Integer(self._val))[2:]

    def dump(self):
        return encoder.encode(univ.Integer(self._val))


_OID_NATIVE_MAP = {
    # DN attributes
    '2.5.4.3': 'common_name',
    '2.5.4.4': 'surname',
    '2.5.4.5': 'serial_number',
    '2.5.4.6': 'country_name',
    '2.5.4.7': 'locality_name',
    '2.5.4.8': 'state_or_province_name',
    '2.5.4.9': 'street_address',
    '2.5.4.10': 'organization_name',
    '2.5.4.11': 'organizational_unit_name',
    '2.5.4.12': 'title',
    '2.5.4.17': 'postal_code',
    '2.5.4.41': 'name',
    '2.5.4.42': 'given_name',
    '2.5.4.43': 'initials',
    '2.5.4.44': 'generation_qualifier',
    '2.5.4.46': 'dn_qualifier',
    '2.5.4.65': 'pseudonym',
    '0.9.2342.19200300.100.1.1': 'user_id',
    '0.9.2342.19200300.100.1.25': 'domain_component',
    '1.2.840.113549.1.9.1': 'email_address',
    # Access methods (AIA / SIA)
    '1.3.6.1.5.5.7.48.1': 'ocsp',
    '1.3.6.1.5.5.7.48.2': 'ca_issuers',
    '1.3.6.1.5.5.7.48.3': 'time_stamping',
    '1.3.6.1.5.5.7.48.5': 'ca_repository',
    # Policy qualifiers
    '1.3.6.1.5.5.7.2.1': 'certification_practice_statement',
    '1.3.6.1.5.5.7.2.2': 'user_notice',
    # Extensions
    '2.5.29.9': 'subject_directory_attributes',
    '2.5.29.14': 'key_identifier',
    '2.5.29.15': 'key_usage',
    '2.5.29.16': 'private_key_usage_period',
    '2.5.29.17': 'subject_alt_name',
    '2.5.29.18': 'issuer_alt_name',
    '2.5.29.19': 'basic_constraints',
    '2.5.29.30': 'name_constraints',
    '2.5.29.31': 'crl_distribution_points',
    '2.5.29.32': 'certificate_policies',
    '2.5.29.33': 'policy_mappings',
    '2.5.29.35': 'authority_key_identifier',
    '2.5.29.36': 'policy_constraints',
    '2.5.29.37': 'extended_key_usage',
    '2.5.29.46': 'freshest_crl',
    '2.5.29.54': 'inhibit_any_policy',
    '1.3.6.1.5.5.7.1.1': 'authority_information_access',
    '1.3.6.1.5.5.7.1.11': 'subject_information_access',
}


class ObjectIdentifier:
    def __init__(self, oid_obj):
        self._dotted = str(oid_obj)

    @property
    def dotted(self):
        return self._dotted

    @property
    def native(self):
        return _OID_NATIVE_MAP.get(self._dotted, self._dotted)

    def __eq__(self, other):
        if isinstance(other, ObjectIdentifier):
            return self._dotted == other._dotted
        if isinstance(other, str):
            return self._dotted == other
        return False

    def __str__(self):
        return self._dotted


class DirectoryString:
    _CHOICE_NAMES = {
        'teletexString': 'teletex_string',
        'printableString': 'printable_string',
        'universalString': 'universal_string',
        'utf8String': 'utf8_string',
        'bmpString': 'bmp_string',
    }

    def __init__(self, ds_obj):
        self._obj = ds_obj
        cname = ds_obj.getName()
        self._name = self._CHOICE_NAMES.get(cname, cname)
        self._chosen = _wrap_asn1_string(ds_obj.getComponent())

    @property
    def name(self):
        return self._name

    @property
    def chosen(self):
        return self._chosen

    @property
    def native(self):
        return str(self._chosen)

    @property
    def contents(self):
        return self._chosen.contents

    def dump(self):
        return encoder.encode(self._obj)


class NameTypeAndValue:
    def __init__(self, atv_obj):
        self._obj = atv_obj
        self._oid = ObjectIdentifier(atv_obj['type'])
        raw_val = bytes(atv_obj['value'])
        self._value = self._decode_value(raw_val)

    def _decode_value(self, raw_val):
        try:
            ds, _ = decoder.decode(raw_val, asn1Spec=rfc5280.DirectoryString())
            return DirectoryString(ds)
        except PyAsn1Error:
            pass
        try:
            any_val, _ = decoder.decode(raw_val)
            wrapped = _wrap_asn1_string(any_val)
            if wrapped is not None:
                return wrapped
            if isinstance(any_val, univ.OctetString):
                return OctetString(bytes(any_val))
            return _GenericNode(any_val)
        except PyAsn1Error:
            return OctetString(raw_val)

    def __getitem__(self, key):
        if key == 'type':
            return self._oid
        if key == 'value':
            return self._value
        raise KeyError(key)

    @property
    def native(self):
        val_native = self._value.native if hasattr(self._value, 'native') else self._value
        return {'type': self._oid.native, 'value': val_native}

    def dump(self):
        return encoder.encode(self._obj)


class RelativeDistinguishedName(list):
    def __init__(self, rdn_obj):
        super().__init__(NameTypeAndValue(atv) for atv in rdn_obj)
        self._obj = rdn_obj

    def dump(self):
        return encoder.encode(self._obj)


class Name:
    def __init__(self, name_obj):
        self._obj = name_obj
        rdn_seq = name_obj['rdnSequence'] if hasattr(name_obj, 'getName') else name_obj
        self._rdns = [RelativeDistinguishedName(rdn) for rdn in rdn_seq]

    @property
    def chosen(self):
        return self._rdns

    @property
    def contents(self):
        der = encoder.encode(self._obj)
        if len(der) >= 2 and (der[1] & 0x80):
            nlen = der[1] & 0x7F
            return der[2 + nlen:]
        return der[2:]

    @property
    def native(self):
        out = {}
        for rdn in self._rdns:
            for ntv in rdn:
                out[ntv['type'].native] = ntv['value'].native
        return out

    def dump(self):
        return encoder.encode(self._obj)

    def __len__(self):
        return len(self._rdns)

    def __eq__(self, other):
        if isinstance(other, Name):
            return self.dump() == other.dump()
        return False


def _parse_asn1_time(choice_name, time_str):
    if choice_name == 'utcTime':
        dt = datetime.datetime.strptime(time_str, '%y%m%d%H%M%SZ')
        return dt.replace(tzinfo=datetime.timezone.utc)
    dt = datetime.datetime.strptime(time_str, '%Y%m%d%H%M%SZ')
    return dt.replace(tzinfo=datetime.timezone.utc)


class _TimeLeaf:
    def __init__(self, time_obj):
        self._obj = time_obj

    @property
    def contents(self):
        return bytes(self._obj)

    @property
    def native(self):
        return str(self._obj)

    def __str__(self):
        return str(self._obj)


class Time:
    def __init__(self, time_obj):
        if isinstance(time_obj, dict) and 'general_time' in time_obj:
            dt = time_obj['general_time']
            gt = useful.GeneralizedTime(dt.strftime('%Y%m%d%H%M%SZ'))
            t = rfc5280.Time()
            t['generalTime'] = gt
            time_obj = t
        self._obj = time_obj
        cname = time_obj.getName()
        self._name = 'utc_time' if cname == 'utcTime' else 'general_time'
        comp = time_obj.getComponent()
        self._chosen = _TimeLeaf(comp)
        self._dt = _parse_asn1_time(cname, str(comp))

    @property
    def name(self):
        return self._name

    @property
    def chosen(self):
        return self._chosen

    @property
    def native(self):
        return self._dt


_GN_NAME_MAP = {
    'otherName': 'other_name',
    'rfc822Name': 'rfc822_name',
    'dNSName': 'dns_name',
    'x400Address': 'x400_address',
    'directoryName': 'directory_name',
    'ediPartyName': 'edi_party_name',
    'uniformResourceIdentifier': 'uniform_resource_identifier',
    'iPAddress': 'ip_address',
    'registeredID': 'registered_id',
}


class _OtherName:
    def __init__(self, on_obj):
        self._obj = on_obj
        self._oid = ObjectIdentifier(on_obj['type-id'])
        raw = bytes(on_obj['value'])
        self._value = self._decode(raw)

    def _decode(self, raw):
        try:
            v, _ = decoder.decode(raw)
            w = _wrap_asn1_string(v)
            if w is not None:
                return w
            if isinstance(v, univ.OctetString):
                return OctetString(bytes(v))
            return _GenericNode(v)
        except PyAsn1Error:
            return OctetString(raw)

    def __getitem__(self, key):
        if key == 'type_id':
            return self._oid
        if key == 'value':
            return self._value
        raise KeyError(key)

    @property
    def native(self):
        v = self._value.native if hasattr(self._value, 'native') else self._value
        return {'type_id': self._oid.dotted, 'value': v}


class GeneralName:
    def __init__(self, gn_obj):
        self._obj = gn_obj
        cname = gn_obj.getName()
        self._name = _GN_NAME_MAP.get(cname, cname)
        comp = gn_obj.getComponent()
        if cname == 'otherName':
            self._chosen = _OtherName(comp)
        elif cname == 'directoryName':
            self._chosen = Name(comp)
        elif cname == 'registeredID':
            self._chosen = ObjectIdentifier(comp)
        elif cname == 'iPAddress':
            self._chosen = OctetString(bytes(comp))
        else:
            w = _wrap_asn1_string(comp)
            self._chosen = w if w is not None else _GenericNode(comp)

    @property
    def name(self):
        return self._name

    @property
    def chosen(self):
        return self._chosen

    @property
    def native(self):
        if self._name == 'ip_address':
            raw = self._chosen.contents
            if len(raw) == 4:
                return str(ipaddress.IPv4Address(raw))
            if len(raw) == 16:
                return str(ipaddress.IPv6Address(raw))
            if len(raw) == 8:
                addr = ipaddress.IPv4Address(raw[:4])
                mask = ipaddress.IPv4Address(raw[4:])
                return f"{addr}/{mask}"
            if len(raw) == 32:
                addr = ipaddress.IPv6Address(raw[:16])
                mask = ipaddress.IPv6Address(raw[16:])
                return f"{addr}/{mask}"
            return raw.hex()
        return self._chosen.native

    def dump(self):
        return encoder.encode(self._obj)


class GeneralNames(list):
    def __init__(self, gns_obj):
        super().__init__(GeneralName(gn) for gn in gns_obj)
        self._obj = gns_obj

    @property
    def native(self):
        return [gn.native for gn in self]


class _GeneralSubtree:
    def __init__(self, gs_obj):
        self._obj = gs_obj
        self._base = GeneralName(gs_obj['base'])
        self._min = Integer(int(gs_obj['minimum'])) if gs_obj['minimum'].isValue else Integer(0)
        self._max = Integer(int(gs_obj['maximum'])) if gs_obj['maximum'].isValue else VOID

    def __getitem__(self, key):
        if key in ('base', 0):
            return self._base
        if key in ('minimum', 1):
            return self._min
        if key in ('maximum', 2):
            return self._max
        raise KeyError(key)


class GeneralSubtrees(list):
    def __init__(self, gss_obj):
        super().__init__(_GeneralSubtree(gs) for gs in gss_obj)
        self._obj = gss_obj


_KEY_USAGE_NAMES = [
    'digital_signature',
    'non_repudiation',
    'key_encipherment',
    'data_encipherment',
    'key_agreement',
    'key_cert_sign',
    'crl_sign',
    'encipher_only',
    'decipher_only',
]

_REASON_FLAGS_NAMES = [
    'unused',
    'key_compromise',
    'ca_compromise',
    'affiliation_changed',
    'superseded',
    'cessation_of_operation',
    'certificate_hold',
    'privilege_withdrawn',
    'aa_compromise',
]


def _bitstring_to_set(bs_obj, names):
    out = set()
    for idx, name in enumerate(names):
        if idx < len(bs_obj) and bs_obj[idx]:
            out.add(name)
    return out


class KeyUsage:
    def __init__(self, ku_obj):
        self._obj = ku_obj
        self._set = _bitstring_to_set(ku_obj, _KEY_USAGE_NAMES)

    @property
    def native(self):
        return self._set


class ReasonFlags:
    def __init__(self, rf_obj):
        self._obj = rf_obj
        self._set = _bitstring_to_set(rf_obj, _REASON_FLAGS_NAMES)

    @property
    def native(self):
        return self._set


class BasicConstraints:
    def __init__(self, bc_obj):
        self._obj = bc_obj

    @property
    def contents(self):
        der = encoder.encode(self._obj)
        if len(der) >= 2 and (der[1] & 0x80):
            nlen = der[1] & 0x7F
            return der[2 + nlen:]
        return der[2:]

    def __getitem__(self, key):
        if key == 'ca':
            val = bool(self._obj['cA']) if self._obj['cA'].isValue else False
            return _ScalarNode(val)
        if key == 'path_len_constraint':
            if self._obj['pathLenConstraint'].isValue:
                return _ScalarNode(int(self._obj['pathLenConstraint']))
            return _ScalarNode(None)
        raise KeyError(key)

    @property
    def native(self):
        return {
            'ca': self['ca'].native,
            'path_len_constraint': self['path_len_constraint'].native,
        }


class ExtKeyUsageSyntax(list):
    def __init__(self, eku_obj):
        super().__init__(ObjectIdentifier(oid) for oid in eku_obj)
        self._obj = eku_obj

    @property
    def native(self):
        return [oid.dotted for oid in self]


class _DisplayTextChoice:
    def __init__(self, dt_obj):
        self._obj = dt_obj
        self._chosen = _wrap_asn1_string(dt_obj.getComponent())

    @property
    def chosen(self):
        return self._chosen

    @property
    def native(self):
        return self._chosen.native if self._chosen else str(self._obj)

    def __bool__(self):
        return True


class _UserNotice(dict):
    def __init__(self, un_obj):
        super().__init__()
        self['notice_ref'] = None
        self['explicit_text'] = None
        if un_obj['noticeRef'].isValue:
            nr = un_obj['noticeRef']
            self['notice_ref'] = {
                'organization': str(nr['organization'].getComponent()),
                'notice_numbers': [int(x) for x in nr['noticeNumbers']],
            }
        if un_obj['explicitText'].isValue:
            self['explicit_text'] = _DisplayTextChoice(un_obj['explicitText'])

    @property
    def native(self):
        return {
            'notice_ref': self['notice_ref'],
            'explicit_text': self['explicit_text'].native if self['explicit_text'] is not None else None,
        }


class _PolicyQualifierInfo:
    def __init__(self, pq_obj):
        self._obj = pq_obj
        self._oid = ObjectIdentifier(pq_obj['policyQualifierId'])
        raw = bytes(pq_obj['qualifier'])
        self._qual = self._decode_qual(raw)

    def _decode_qual(self, raw):
        if self._oid.dotted == '1.3.6.1.5.5.7.2.2':
            try:
                un, _ = decoder.decode(raw, asn1Spec=rfc5280.UserNotice())
                return _UserNotice(un)
            except PyAsn1Error:
                pass
        try:
            v, _ = decoder.decode(raw)
            w = _wrap_asn1_string(v)
            if w is not None:
                return w
            if isinstance(v, univ.Sequence):
                un, _ = decoder.decode(raw, asn1Spec=rfc5280.UserNotice())
                return _UserNotice(un)
            return str(v)
        except PyAsn1Error:
            return raw

    def __getitem__(self, key):
        if key == 'policy_qualifier_id':
            return self._oid
        if key == 'qualifier':
            return self._qual
        raise KeyError(key)

    @property
    def native(self):
        q = self._qual.native if hasattr(self._qual, 'native') else self._qual
        return {'policy_qualifier_id': self._oid.native, 'qualifier': q}


class _PolicyInformation:
    def __init__(self, pi_obj):
        self._obj = pi_obj
        self._oid = ObjectIdentifier(pi_obj['policyIdentifier'])
        if pi_obj['policyQualifiers'].isValue:
            self._quals = [_PolicyQualifierInfo(q) for q in pi_obj['policyQualifiers']]
        else:
            self._quals = VOID

    def __getitem__(self, key):
        if key == 'policy_identifier':
            return self._oid
        if key == 'policy_qualifiers':
            return self._quals
        raise KeyError(key)

    @property
    def native(self):
        return {
            'policy_identifier': self._oid.dotted,
            'policy_qualifiers': [q.native for q in self._quals] if self._quals is not VOID else None,
        }


class CertificatePolicies(list):
    def __init__(self, cp_obj):
        super().__init__(_PolicyInformation(pi) for pi in cp_obj)
        self._obj = cp_obj

    @property
    def native(self):
        return [pi.native for pi in self]


class _PolicyMapping:
    def __init__(self, pm_obj):
        self._obj = pm_obj
        self._issuer = ObjectIdentifier(pm_obj['issuerDomainPolicy'])
        self._subject = ObjectIdentifier(pm_obj['subjectDomainPolicy'])

    def __getitem__(self, key):
        if key == 'issuer_domain_policy':
            return self._issuer
        if key == 'subject_domain_policy':
            return self._subject
        raise KeyError(key)


class PolicyMappings(list):
    def __init__(self, pm_obj):
        super().__init__(_PolicyMapping(m) for m in pm_obj)
        self._obj = pm_obj


class NameConstraints:
    def __init__(self, nc_obj):
        self._obj = nc_obj
        self._perm = GeneralSubtrees(nc_obj['permittedSubtrees']) if nc_obj['permittedSubtrees'].isValue else VOID
        self._excl = GeneralSubtrees(nc_obj['excludedSubtrees']) if nc_obj['excludedSubtrees'].isValue else VOID

    def __getitem__(self, key):
        if key == 'permitted_subtrees':
            return self._perm
        if key == 'excluded_subtrees':
            return self._excl
        raise KeyError(key)


class PolicyConstraints:
    def __init__(self, pc_obj):
        self._obj = pc_obj

    def __getitem__(self, key):
        if key == 'require_explicit_policy':
            v = int(self._obj['requireExplicitPolicy']) if self._obj['requireExplicitPolicy'].isValue else None
            return _ScalarNode(v)
        if key == 'inhibit_policy_mapping':
            v = int(self._obj['inhibitPolicyMapping']) if self._obj['inhibitPolicyMapping'].isValue else None
            return _ScalarNode(v)
        raise KeyError(key)

    @property
    def native(self):
        return {
            'require_explicit_policy': self['require_explicit_policy'].native,
            'inhibit_policy_mapping': self['inhibit_policy_mapping'].native,
        }


class AuthorityKeyIdentifier:
    def __init__(self, aki_obj):
        self._obj = aki_obj
        self._kid = OctetString(bytes(aki_obj['keyIdentifier'])) if aki_obj['keyIdentifier'].isValue else VOID
        self._aci = GeneralNames(aki_obj['authorityCertIssuer']) if aki_obj['authorityCertIssuer'].isValue else VOID
        self._acsn = Integer(int(aki_obj['authorityCertSerialNumber'])) if aki_obj['authorityCertSerialNumber'].isValue else VOID

    def __getitem__(self, key):
        if key == 'key_identifier':
            return self._kid
        if key == 'authority_cert_issuer':
            return self._aci
        if key == 'authority_cert_serial_number':
            return self._acsn
        raise KeyError(key)


class _DistributionPointName:
    def __init__(self, dpn_obj):
        self._obj = dpn_obj
        cname = dpn_obj.getName()
        if cname == 'fullName':
            self._name = 'full_name'
            self._chosen = GeneralNames(dpn_obj.getComponent())
        else:
            self._name = 'name_relative_to_crl_issuer'
            self._chosen = RelativeDistinguishedName(dpn_obj.getComponent())

    @property
    def name(self):
        return self._name

    @property
    def chosen(self):
        return self._chosen


class _DistributionPoint:
    def __init__(self, dp_obj):
        self._obj = dp_obj
        self._dp = _DistributionPointName(dp_obj['distributionPoint']) if dp_obj['distributionPoint'].isValue else VOID
        self._reasons = ReasonFlags(dp_obj['reasons']) if dp_obj['reasons'].isValue else VOID
        self._issuer = GeneralNames(dp_obj['cRLIssuer']) if dp_obj['cRLIssuer'].isValue else VOID

    def __getitem__(self, key):
        if key == 'distribution_point':
            return self._dp
        if key == 'reasons':
            return self._reasons
        if key == 'crl_issuer':
            return self._issuer
        raise KeyError(key)


class CRLDistributionPoints(list):
    def __init__(self, crldp_obj):
        super().__init__(_DistributionPoint(dp) for dp in crldp_obj)
        self._obj = crldp_obj


class _AccessDescription:
    def __init__(self, ad_obj):
        self._obj = ad_obj
        self._method = ObjectIdentifier(ad_obj['accessMethod'])
        self._location = GeneralName(ad_obj['accessLocation'])

    def __getitem__(self, key):
        if key == 'access_method':
            return self._method
        if key == 'access_location':
            return self._location
        raise KeyError(key)


class AuthorityInfoAccessSyntax(list):
    def __init__(self, aia_obj):
        super().__init__(_AccessDescription(ad) for ad in aia_obj)
        self._obj = aia_obj


class PrivateKeyUsagePeriod:
    def __init__(self, pkup_obj):
        self._obj = pkup_obj

    def __getitem__(self, key):
        if key == 'not_before':
            if self._obj['notBefore'].isValue:
                dt = _parse_asn1_time('generalTime', str(self._obj['notBefore']))
                return _ScalarNode(dt)
            return _ScalarNode(None)
        if key == 'not_after':
            if self._obj['notAfter'].isValue:
                dt = _parse_asn1_time('generalTime', str(self._obj['notAfter']))
                return _ScalarNode(dt)
            return _ScalarNode(None)
        raise KeyError(key)


class _Attribute:
    def __init__(self, attr_obj):
        self._obj = attr_obj
        self._type = ObjectIdentifier(attr_obj['type'])
        self._values = []
        for raw in attr_obj['values']:
            try:
                v, _ = decoder.decode(bytes(raw))
                w = _wrap_asn1_string(v)
                self._values.append(w if w is not None else _GenericNode(v))
            except PyAsn1Error:
                self._values.append(OctetString(bytes(raw)))

    def __getitem__(self, key):
        if key == 'type':
            return self._type
        if key == 'values':
            return self._values
        raise KeyError(key)


class SubjectDirectoryAttributes(list):
    def __init__(self, sda_obj):
        super().__init__(_Attribute(a) for a in sda_obj)
        self._obj = sda_obj


_EXT_SPEC_MAP = {
    '2.5.29.9': (rfc5280.SubjectDirectoryAttributes, SubjectDirectoryAttributes),
    '2.5.29.14': (rfc5280.SubjectKeyIdentifier, lambda o: OctetString(bytes(o))),
    '2.5.29.15': (rfc5280.KeyUsage, KeyUsage),
    '2.5.29.16': (rfc5280.PrivateKeyUsagePeriod, PrivateKeyUsagePeriod),
    '2.5.29.17': (rfc5280.SubjectAltName, GeneralNames),
    '2.5.29.18': (rfc5280.IssuerAltName, GeneralNames),
    '2.5.29.19': (rfc5280.BasicConstraints, BasicConstraints),
    '2.5.29.30': (rfc5280.NameConstraints, NameConstraints),
    '2.5.29.31': (rfc5280.CRLDistributionPoints, CRLDistributionPoints),
    '2.5.29.32': (rfc5280.CertificatePolicies, CertificatePolicies),
    '2.5.29.33': (rfc5280.PolicyMappings, PolicyMappings),
    '2.5.29.35': (rfc5280.AuthorityKeyIdentifier, AuthorityKeyIdentifier),
    '2.5.29.36': (rfc5280.PolicyConstraints, PolicyConstraints),
    '2.5.29.37': (rfc5280.ExtKeyUsageSyntax, ExtKeyUsageSyntax),
    '2.5.29.46': (rfc5280.FreshestCRL, CRLDistributionPoints),
    '2.5.29.54': (rfc5280.InhibitAnyPolicy, lambda o: _ScalarNode(int(o))),
    '1.3.6.1.5.5.7.1.1': (rfc5280.AuthorityInfoAccessSyntax, AuthorityInfoAccessSyntax),
    '1.3.6.1.5.5.7.1.11': (rfc5280.SubjectInfoAccessSyntax, AuthorityInfoAccessSyntax),
    '1.3.6.1.5.5.7.48.1.5': (univ.Null, lambda o: _ScalarNode(None)),
}


class _ExtnValue:
    def __init__(self, oid_str, raw_bytes):
        self._oid = oid_str
        self._raw = bytes(raw_bytes)
        self._parsed = None

    @property
    def contents(self):
        return self._raw

    @property
    def native(self):
        return self._raw

    @property
    def parsed(self):
        if self._parsed is None:
            spec_entry = _EXT_SPEC_MAP.get(self._oid)
            if spec_entry is not None:
                asn1_cls, wrapper_cls = spec_entry
                decoded, _ = decoder.decode(self._raw, asn1Spec=asn1_cls())
                self._parsed = wrapper_cls(decoded)
            else:
                self._parsed = OctetString(self._raw)
        return self._parsed


class Extension:
    def __init__(self, ext_obj):
        self._obj = ext_obj
        self._oid = ObjectIdentifier(ext_obj['extnID'])
        self._critical = bool(ext_obj['critical']) if ext_obj['critical'].isValue else False
        self._val = _ExtnValue(self._oid.dotted, bytes(ext_obj['extnValue']))

    @property
    def contents(self):
        der = encoder.encode(self._obj)
        if len(der) >= 2 and (der[1] & 0x80):
            nlen = der[1] & 0x7F
            return der[2 + nlen:]
        return der[2:]

    def __getitem__(self, key):
        if key == 'extn_id':
            return self._oid
        if key == 'critical':
            return _ScalarNode(self._critical)
        if key == 'extn_value':
            return self._val
        raise KeyError(key)


class _ScalarNode:
    def __init__(self, val):
        self._val = val

    @property
    def native(self):
        return self._val

    @property
    def contents(self):
        return b''


class _GenericNode:
    def __init__(self, obj):
        self._obj = obj

    @property
    def native(self):
        if isinstance(self._obj, univ.ObjectIdentifier):
            return str(self._obj)
        if isinstance(self._obj, univ.OctetString):
            return bytes(self._obj)
        if isinstance(self._obj, univ.Integer):
            return int(self._obj)
        if isinstance(self._obj, univ.Boolean):
            return bool(self._obj)
        if isinstance(self._obj, univ.Null):
            return None
        return str(self._obj)

    @property
    def contents(self):
        if isinstance(self._obj, univ.Null):
            return b''
        if hasattr(self._obj, 'asOctets'):
            return self._obj.asOctets()
        return bytes(self._obj)


_ALG_NAME_MAP = {
    '1.2.840.113549.1.1.1': 'rsa',
    '1.2.840.113549.1.1.10': 'rsassa_pss',
    '1.2.840.113549.1.1.11': 'sha256_rsa',
    '1.2.840.113549.1.1.12': 'sha384_rsa',
    '1.2.840.113549.1.1.13': 'sha512_rsa',
    '1.2.840.113549.1.1.2': 'md2_rsa',
    '1.2.840.113549.1.1.4': 'md5_rsa',
    '1.2.840.113549.1.1.5': 'sha1_rsa',
    '1.2.840.10045.2.1': 'ec',
    '1.2.840.10045.4.1': 'sha1_ecdsa',
    '1.2.840.10045.4.3.2': 'sha256_ecdsa',
    '1.2.840.10045.4.3.3': 'sha384_ecdsa',
    '1.2.840.10045.4.3.4': 'sha512_ecdsa',
    '1.2.840.10040.4.1': 'dsa',
    '1.2.840.10040.4.3': 'sha1_dsa',
    '2.16.840.1.101.3.4.3.1': 'sha224_dsa',
    '2.16.840.1.101.3.4.3.2': 'sha256_dsa',
    '1.3.101.112': 'ed25519',
    '1.3.101.113': 'ed448',
}


class _AlgOid(ObjectIdentifier):
    @property
    def native(self):
        return _ALG_NAME_MAP.get(self._dotted, self._dotted)


_EC_CURVE_OID_NAMES = {
    '1.2.840.10045.3.1.7': 'secp256r1',
    '1.3.132.0.34': 'secp384r1',
    '1.3.132.0.35': 'secp521r1',
    '1.3.132.0.10': 'secp256k1',
}


class _NamedCurveOid(ObjectIdentifier):
    @property
    def native(self):
        return _EC_CURVE_OID_NAMES.get(self._dotted, self._dotted)


class _EcNamedParam:
    def __init__(self, oid_obj, raw_bytes):
        self._oid = _NamedCurveOid(oid_obj)
        self._raw = raw_bytes

    @property
    def name(self):
        return 'named'

    @property
    def chosen(self):
        return self._oid

    @property
    def contents(self):
        return self._raw


class _AlgorithmIdentifier:
    def __init__(self, alg_obj):
        self._obj = alg_obj
        self._oid = _AlgOid(alg_obj['algorithm'])
        if alg_obj['parameters'].isValue:
            raw_p = bytes(alg_obj['parameters'])
            try:
                p, _ = decoder.decode(raw_p)
                if isinstance(p, univ.ObjectIdentifier) and self._oid.dotted == '1.2.840.10045.2.1':
                    self._params = _EcNamedParam(p, raw_p)
                else:
                    self._params = _GenericNode(p)
            except PyAsn1Error:
                self._params = OctetString(raw_p)
        else:
            self._params = _ScalarNode(None)

    def __contains__(self, key):
        return key in ('algorithm', 'parameters')

    def __getitem__(self, key):
        if key == 'algorithm':
            return self._oid
        if key == 'parameters':
            return self._params
        raise KeyError(key)


class _PublicKeyBitString:
    def __init__(self, raw_bytes, crypto_key=None):
        self._bytes = bytes(raw_bytes)
        self._crypto_key = crypto_key

    @property
    def contents(self):
        return bytes([0]) + self._bytes

    @property
    def native(self):
        return self._bytes

    @property
    def parsed(self):
        if isinstance(self._crypto_key, rsa.RSAPublicKey):
            nums = self._crypto_key.public_numbers()
            return _ScalarNode({'modulus': nums.n, 'public_exponent': nums.e})
        return self


class SubjectPublicKeyInfo:
    def __init__(self, spki_obj):
        self._obj = spki_obj
        self._alg = _AlgorithmIdentifier(spki_obj['algorithm'])
        self._raw_key = spki_obj['subjectPublicKey'].asOctets()
        self._crypto_key = None
        try:
            self._crypto_key = load_der_public_key(encoder.encode(spki_obj))
        except Exception:
            self._crypto_key = None
        self._pk = _PublicKeyBitString(self._raw_key, self._crypto_key)

    def __getitem__(self, key):
        if key == 'algorithm':
            return self._alg
        if key == 'public_key':
            return self._pk
        raise KeyError(key)

    @property
    def algorithm(self):
        return self._alg['algorithm'].native

    @property
    def bit_size(self):
        if isinstance(self._crypto_key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)) or hasattr(self._crypto_key, 'key_size'):
            return self._crypto_key.key_size
        return len(self._raw_key) * 8

    @property
    def sha1(self):
        return hashlib.sha1(self._raw_key).digest()


class _SerialNumber:
    def __init__(self, val):
        self._val = int(val)

    def __int__(self):
        return self._val

    @property
    def native(self):
        return self._val

    @property
    def contents(self):
        der = encoder.encode(univ.Integer(self._val))
        if der[1] & 0x80:
            nlen = der[1] & 0x7F
            return der[2 + nlen:]
        return der[2:]


class _Version:
    _MAP = {0: 'v1', 1: 'v2', 2: 'v3'}

    def __init__(self, val):
        self._val = int(val)

    def __int__(self):
        return self._val

    @property
    def native(self):
        return self._MAP.get(self._val, f'v{self._val + 1}')


class TbsCertificate:
    def __init__(self, tbs_obj):
        self._obj = tbs_obj
        self._version = _Version(int(tbs_obj['version']) if tbs_obj['version'].isValue else 0)
        self._serial = _SerialNumber(int(tbs_obj['serialNumber']))
        self._sig = _AlgorithmIdentifier(tbs_obj['signature'])
        self._issuer = Name(tbs_obj['issuer'])
        self._subject = Name(tbs_obj['subject'])
        self._validity = {
            'not_before': Time(tbs_obj['validity']['notBefore']),
            'not_after': Time(tbs_obj['validity']['notAfter']),
        }
        self._spki = SubjectPublicKeyInfo(tbs_obj['subjectPublicKeyInfo'])
        self._extensions = [Extension(e) for e in tbs_obj['extensions']] if tbs_obj['extensions'].isValue else []

    def __getitem__(self, key):
        if key == 'version':
            return self._version
        if key == 'serial_number':
            return self._serial
        if key == 'signature':
            return self._sig
        if key == 'issuer':
            return self._issuer
        if key == 'subject':
            return self._subject
        if key == 'validity':
            return self._validity
        if key == 'subject_public_key_info':
            return self._spki
        if key == 'extensions':
            return self._extensions
        raise KeyError(key)


class Certificate:
    def __init__(self, der_bytes):
        self._der = bytes(der_bytes)
        cert_obj, _ = decoder.decode(self._der, asn1Spec=rfc5280.Certificate())
        self._obj = cert_obj
        self._tbs = TbsCertificate(cert_obj['tbsCertificate'])
        self._sig_alg = _AlgorithmIdentifier(cert_obj['signatureAlgorithm'])
        self._sig_val = _ScalarNode(cert_obj['signature'].asOctets())
        try:
            self._crypto_cert = crypto_x509.load_der_x509_certificate(self._der)
        except Exception:
            self._crypto_cert = None

    def __getitem__(self, key):
        if key == 'tbs_certificate':
            return self._tbs
        if key == 'signature_algorithm':
            return self._sig_alg
        if key == 'signature_value':
            return self._sig_val
        raise KeyError(key)

    @property
    def issuer(self):
        return self._tbs['issuer']

    @property
    def subject(self):
        return self._tbs['subject']

    @property
    def public_key(self):
        return self._tbs['subject_public_key_info']

    @property
    def sha1(self):
        return hashlib.sha1(self._der).digest()

    def dump(self):
        return self._der


class _X509Namespace:
    Certificate = Certificate
    TbsCertificate = TbsCertificate
    Name = Name
    NameTypeAndValue = NameTypeAndValue
    DirectoryString = DirectoryString
    GeneralNames = GeneralNames
    GeneralSubtrees = GeneralSubtrees
    CertificatePolicies = CertificatePolicies
    OctetString = OctetString
    Integer = Integer
    Time = Time
    VOID = VOID


x509 = _X509Namespace()


def decode_pem_or_der(byte_data):
    if not isinstance(byte_data, bytes):
        raise TypeError("byte_data must be a byte string")
    if byte_data[0] == 0x4D:  # 'M'
        byte_data = base64.b64decode(byte_data)
    if b'-----BEGIN ' in byte_data:
        begin_marker = b'-----BEGIN '
        start = byte_data.find(begin_marker)
        end_hdr = byte_data.find(b'-----', start + len(begin_marker))
        file_type = byte_data[start + len(begin_marker):end_hdr].decode('ascii', errors='replace').strip()
        if file_type != 'CERTIFICATE':
            raise TypeError("CERTIFICATE expected, but got {}".format(file_type))
        end_footer = byte_data.find(b'-----END ', end_hdr)
        b64_body = byte_data[end_hdr + 5:end_footer]
        byte_data = base64.b64decode(b64_body)
    if byte_data[0] != 0x30:
        raise TypeError("Leading byte is not 0x30 - this is not a certificate")
    if byte_data[1] & 0xF0 != 0x80:
        raise TypeError("Second byte is not 0x8n - this is not a certificate")
    return byte_data
