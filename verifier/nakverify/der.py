"""Strict DER decoding of Fulcio UTF8String extension values (SPEC R4)."""

UTF8STRING = 0x0C


class DerError(ValueError):
    """The bytes are not exactly one canonical DER UTF8String."""


def decode_utf8string(data: bytes) -> str:
    """Return the string iff `data` is exactly one canonical DER UTF8String; else raise DerError.

    Canonical means: tag 0x0C; definite length in minimal form (short form below 128, long form with
    1-4 length octets, no leading zero octet, value >= 128); content of exactly that length; no
    trailing bytes; valid UTF-8. Equivalently, encode_utf8string(result) == data.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise DerError("not bytes")
    data = bytes(data)
    if len(data) < 2:
        raise DerError("too short for a TLV")
    if data[0] != UTF8STRING:
        raise DerError(f"wrong tag 0x{data[0]:02x} (expected 0x0c UTF8String)")
    first = data[1]
    if first < 0x80:
        length, hdr = first, 2
    elif first == 0x80:
        raise DerError("indefinite length is not DER")
    else:
        n = first & 0x7F
        if n > 4:
            raise DerError(f"length field of {n} octets")
        if len(data) < 2 + n:
            raise DerError("truncated length field")
        lb = data[2:2 + n]
        if lb[0] == 0x00:
            raise DerError("non-minimal length (leading zero octet)")
        length = int.from_bytes(lb, "big")
        if length < 0x80:
            raise DerError("non-minimal length (long form for a short length)")
        hdr = 2 + n
    content = data[hdr:]
    if len(content) < length:
        raise DerError(f"truncated content ({len(content)} < {length})")
    if len(content) > length:
        raise DerError(f"{len(content) - length} trailing byte(s)")
    try:
        return content.decode("utf-8", errors="strict")
    except UnicodeDecodeError as e:
        raise DerError(f"invalid UTF-8: {e.reason}") from None


def encode_utf8string(s: str) -> bytes:
    """Canonical DER encoding of a UTF8String (used by tests and the local CA)."""
    b = s.encode("utf-8")
    n = len(b)
    if n < 0x80:
        return bytes([UTF8STRING, n]) + b
    lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([UTF8STRING, 0x80 | len(lb)]) + lb + b
