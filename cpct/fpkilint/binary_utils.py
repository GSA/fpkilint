import sys
import subprocess
from pathlib import Path

from asn1crypto import core, parser


DER_ASCII_BINARY_DIR = Path(__file__).resolve().parent

_PLATFORM_DER2ASCII_BINARY = {
    "cygwin": "der2ascii.exe",
    "darwin": "der2ascii.darwin",
    "win32": "der2ascii.exe",
}

_ASN1_CLASS_NAMES = {
    0: "UNIVERSAL",
    1: "APPLICATION",
    2: "CONTEXT",
    3: "PRIVATE",
}

_UNIVERSAL_TAG_NAMES = {
    1: "BOOLEAN",
    2: "INTEGER",
    3: "BIT_STRING",
    4: "OCTET_STRING",
    5: "NULL",
    6: "OBJECT_IDENTIFIER",
    12: "UTF8String",
    16: "SEQUENCE",
    17: "SET",
    18: "NumericString",
    19: "PrintableString",
    20: "TeletexString",
    22: "IA5String",
    23: "UTCTime",
    24: "GeneralizedTime",
    30: "BMPString",
}

_PRIMITIVE_DECODERS = {
    1: core.Boolean,
    2: core.Integer,
    5: core.Null,
    6: core.ObjectIdentifier,
    12: core.UTF8String,
    18: core.NumericString,
    19: core.PrintableString,
    22: core.IA5String,
    23: core.UTCTime,
    24: core.GeneralizedTime,
    30: core.BMPString,
}


def der2ascii_binary_path(platform=None):
    platform = platform or sys.platform
    binary_name = _PLATFORM_DER2ASCII_BINARY.get(platform, "der2ascii")
    return DER_ASCII_BINARY_DIR / binary_name


def der2ascii(binary_der):
    binary_path = der2ascii_binary_path()
    completed_process = subprocess.run(
        [str(binary_path)],
        input=binary_der,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    if completed_process.returncode != 0:
        message = completed_process.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"{binary_path.name} failed: {message}")

    return completed_process.stdout.decode("utf-8")


def render_der_as_text(binary_der, prefer_external=True):
    if prefer_external:
        try:
            return der2ascii(binary_der)
        except (FileNotFoundError, OSError, RuntimeError):
            pass

    return python_der_to_text(binary_der)


def python_der_to_text(binary_der):
    lines = _render_der_value(binary_der, 0)
    return "\n".join(lines)


def _render_der_value(binary_der, depth):
    try:
        asn1_class, method, tag, header, content, trailer = parser.parse(binary_der)
    except ValueError:
        return [_indent(depth) + f"RAW_BYTES {{ {_hex(binary_der)} }}"]

    lines = _render_der_node(asn1_class, method, tag, header, content, depth)

    if trailer:
        lines.extend(_render_der_value(trailer, depth))

    return lines


def _render_der_node(asn1_class, method, tag, header, content, depth):
    label = _label_for(asn1_class, tag)

    if method == 1:
        return _render_constructed_node(label, content, depth)

    value = _decode_primitive_value(tag, header + content) if asn1_class == 0 else _hex(content)
    if value:
        return [_indent(depth) + f"{label} {{ {value} }}"]
    return [_indent(depth) + f"{label} {{}}"]


def _render_constructed_node(label, content, depth):
    lines = [_indent(depth) + f"{label} {{"]
    remaining = content

    while remaining:
        try:
            asn1_class, method, tag, header, child_content, trailer = parser.parse(remaining)
        except ValueError:
            lines.append(_indent(depth + 1) + f"RAW_BYTES {{ {_hex(remaining)} }}")
            break

        lines.extend(_render_der_node(asn1_class, method, tag, header, child_content, depth + 1))
        remaining = trailer

    lines.append(_indent(depth) + "}")
    return lines


def _label_for(asn1_class, tag):
    if asn1_class == 0:
        return _UNIVERSAL_TAG_NAMES.get(tag, f"UNIVERSAL_{tag}")

    class_name = _ASN1_CLASS_NAMES.get(asn1_class, f"CLASS_{asn1_class}")
    return f"{class_name}_{tag}"


def _decode_primitive_value(tag, full_der):
    decoder = _PRIMITIVE_DECODERS.get(tag)
    if decoder is None:
        return _hex(full_der)

    try:
        native_value = decoder.load(full_der).native
    except ValueError:
        return _hex(full_der)

    if native_value is None:
        return ""

    return str(native_value)


def _indent(depth):
    return "  " * depth


def _hex(binary_data):
    return " ".join(f"{byte:02X}" for byte in binary_data)

