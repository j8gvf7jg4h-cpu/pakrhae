"""Golden vectors from DESIGN_SPEC §6.1, checked against independent oracles."""
from __future__ import annotations

import pytest

from framewright.codec import get_codec
from framewright.codec.base import RawSlice
from framewright.decode import load_map_obj
from framewright.diagnostics.engine import analyse
from tests import oracle as O

# (id, format, hex, expected code, expected kind, expected LRC/CRC note)
GOLDEN = [
    ("V1", "rtu", O.PUBLISHED["read2"], "OK", "request"),
    ("V2", "rtu", O.PUBLISHED["read1"], "OK", "request"),
    ("V3", "rtu", O.PUBLISHED["spec_example"], "OK", "request"),
    ("V4", "rtu", O.PUBLISHED["response2"], "OK", "response"),
    ("V6", "ascii", O.PUBLISHED["ascii_example"], "OK", "request"),
    ("V7", "rtu", O.PUBLISHED["exception02"], "OK", "exception"),
    ("V8", "rtu", O.PUBLISHED["quantity_zero"], "E_QUANTITY_ZERO", "request"),
]


def test_oracle_agrees_with_published_vectors():
    """The independent oracle re-derives every published CRC and LRC by hand."""
    for key in ("read2", "read1", "spec_example", "response2", "exception02", "quantity_zero"):
        raw = O.H(O.PUBLISHED[key])
        transmitted = raw[-2] | (raw[-1] << 8)
        assert O.crc16(raw[:-2]) == transmitted, key
    # CRC-16/MODBUS check value for "123456789" is 0x4B37.
    assert O.crc16(b"123456789") == 0x4B37
    # ASCII example: LRC of 11 03 00 6B 00 03 is 0x7E (DESIGN_SPEC §6.1).
    assert O.lrc(bytes.fromhex("11 03 00 6B 00 03")) == 0x7E
    # The constructors reproduce the published bytes exactly.
    assert O.rtu(0x01, 0x03, bytes.fromhex("00 00 00 02")) == O.H(O.PUBLISHED["read2"])
    assert O.ascii_frame(0x11, 0x03, bytes.fromhex("00 6B 00 03")) == O.H(O.PUBLISHED["ascii_example"])
    assert O.rtu(0x01, 0x03, bytes.fromhex("00 00 00 00")) == O.H(O.PUBLISHED["quantity_zero"])


@pytest.mark.parametrize("vid,fmt,hex_text,expect_code,expect_kind", GOLDEN)
def test_golden_vector(vid, fmt, hex_text, expect_code, expect_kind):
    raw = O.H(hex_text)
    codec = get_codec(fmt)
    frame = codec.parse(RawSlice(0, raw), 0)
    assert frame.code == expect_code, vid
    assert frame.kind == expect_kind, vid
    # every accepted golden vector round-trips through encode()
    if expect_code == "OK":
        assert codec.encode(frame) == raw


def test_vector5_read_coils_pair():
    """DESIGN_SPEC §6.1 vector 5: read 10 coils, response byte count 2."""
    req = O.rtu(0x01, 0x01, bytes.fromhex("00 00 00 0A"))
    resp = O.rtu(0x01, 0x01, bytes.fromhex("02 FF 03"))
    frames = list(analyse(req + resp, content_format="rtu"))
    assert [f.code for f in frames] == ["OK", "OK"]
    assert frames[1].byte_count == 2
    assert frames[1].values == bytes.fromhex("FF 03")


def test_vector4_response_carries_values_10_and_11():
    """DESIGN_SPEC §6.1 vector 4: response with two registers, values 10 and 11."""
    regmap = load_map_obj(O.map_obj([
        {"address": 40001, "type": "uint16", "scale": 1, "unit": ""},
        {"address": 40002, "type": "uint16", "scale": 1, "unit": ""},
    ]))
    data = O.H(O.PUBLISHED["read2"]) + O.H(O.PUBLISHED["response2"])
    frames = list(analyse(data, content_format="rtu", regmap=regmap))
    assert [f.code for f in frames] == ["OK", "OK"]
    values = [entry["value"] for entry in frames[1].decoded]
    assert values == [10, 11]
