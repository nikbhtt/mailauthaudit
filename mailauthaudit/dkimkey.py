"""Read the RSA key size from a DKIM p= value without any crypto dependency.

p= is base64 of a DER SubjectPublicKeyInfo (or, rarely, a bare RSAPublicKey).
We walk just enough ASN.1 to reach the modulus INTEGER and count its bits.
"""

from __future__ import annotations

import base64
import binascii


class KeyError_(ValueError):
    pass


def _read_tlv(buf: bytes, i: int):
    if i + 2 > len(buf):
        raise KeyError_("truncated DER")
    tag = buf[i]
    length = buf[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or i + n > len(buf):
            raise KeyError_("bad DER length")
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    if i + length > len(buf):
        raise KeyError_("truncated DER value")
    return tag, buf[i:i + length], i + length


def _rsa_public_key_bits(der: bytes) -> int:
    tag, body, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise KeyError_("RSAPublicKey is not a SEQUENCE")
    tag, modulus, _ = _read_tlv(body, 0)
    if tag != 0x02:
        raise KeyError_("modulus is not an INTEGER")
    modulus = modulus.lstrip(b"\x00")
    if not modulus:
        raise KeyError_("empty modulus")
    return (len(modulus) - 1) * 8 + modulus[0].bit_length()


def rsa_bits(p_value: str) -> int:
    try:
        der = base64.b64decode("".join(p_value.split()), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeyError_("p= is not valid base64") from exc
    tag, body, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise KeyError_("key is not a DER SEQUENCE")
    first_tag, _, j = _read_tlv(body, 0)
    if first_tag == 0x30:  # SubjectPublicKeyInfo: AlgorithmIdentifier, BIT STRING
        tag, bits, _ = _read_tlv(body, j)
        if tag != 0x03 or not bits:
            raise KeyError_("missing subjectPublicKey BIT STRING")
        return _rsa_public_key_bits(bits[1:])  # skip unused-bits byte
    if first_tag == 0x02:  # bare RSAPublicKey
        return _rsa_public_key_bits(der)
    raise KeyError_("unrecognised key structure")


# --- helpers used by tests and the example generator -------------------------------------------

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


RSA_OID_ALGID = bytes.fromhex("300d06092a864886f70d0101010500")


def fake_rsa_p(bits: int) -> str:
    """A structurally valid RSA SPKI with a modulus of exactly `bits` bits (not a usable key)."""
    modulus = (1 << (bits - 1)) | 1
    mbytes = modulus.to_bytes((bits + 7) // 8, "big")
    if mbytes[0] & 0x80:
        mbytes = b"\x00" + mbytes
    rsa = _der(0x30, _der(0x02, mbytes) + _der(0x02, b"\x01\x00\x01"))
    spki = _der(0x30, RSA_OID_ALGID + _der(0x03, b"\x00" + rsa))
    return base64.b64encode(spki).decode()
