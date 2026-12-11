"""SPEC R4: strict DER UTF8String decoding (edge cases)."""
import pytest
from nakverify.der import DerError, decode_utf8string as dec, encode_utf8string as enc


@pytest.mark.parametrize("s", ["", "0", "1001", "123456789", "é", "x" * 127, "x" * 128, "x" * 255, "x" * 256,
                               "x" * 70000, "é" * 100])
def test_roundtrip_canonical(s):
    assert dec(enc(s)) == s


def test_long_form_boundaries():
    assert enc("x" * 127)[:2] == b"\x0c\x7f"
    assert enc("x" * 128)[:3] == b"\x0c\x81\x80"
    assert enc("x" * 256)[:4] == b"\x0c\x82\x01\x00"


@pytest.mark.parametrize("tag", [0x13, 0x16, 0x04, 0x0D, 0x2C, 0x1E, 0x8C, 0x00])
def test_wrong_tag(tag):
    with pytest.raises(DerError, match="wrong tag"):
        dec(bytes([tag, 4]) + b"1001")


@pytest.mark.parametrize("data,msg", [
    (b"", "too short"), (b"\x0c", "too short"),
    (b"\x0c\x80" + b"1001\x00\x00", "indefinite"),                 # BER indefinite length
    (b"\x0c\x81\x04" + b"1001", "non-minimal"),                     # long form for a short length
    (b"\x0c\x82\x00\x04" + b"1001", "non-minimal"),                 # leading zero octet
    (b"\x0c\x82\x00\x80" + b"x" * 128, "non-minimal"),              # leading zero, long length
    (b"\x0c\x85\x00\x00\x00\x00\x04" + b"1001", "octets"),          # 5 length octets
    (b"\x0c\xff" + b"1001", "octets"),                              # reserved 0xff
    (b"\x0c\x82\x01", "truncated length"),
    (b"\x0c\x05" + b"1001", "truncated content"),
    (b"\x0c\x81\x80" + b"x" * 127, "truncated content"),
    (b"\x0c\x04" + b"1001\x00", "trailing"),                        # trailing NUL
    (b"\x0c\x04" + b"1001" + b"\x0c\x04" + b"1002", "trailing"),    # a second TLV after the first
    (b"\x0c\x02" + b"\xff\xfe", "UTF-8"),
    (b"\x0c\x02" + b"\xc0\xaf", "UTF-8"),                           # overlong encoding of '/'
    (b"\x0c\x03" + b"\xed\xa0\x80", "UTF-8"),                       # UTF-16 surrogate
])
def test_malformed(data, msg):
    with pytest.raises(DerError, match=msg):
        dec(data)


def test_not_bytes():
    with pytest.raises(DerError):
        dec("0c041001")
