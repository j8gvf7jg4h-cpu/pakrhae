"""Register-map decoding — DESIGN_SPEC §7, cases V-01 to V-09."""
from __future__ import annotations

import math

import pytest

from framewright.decode import MapInvalidError, load_map_obj
from framewright.diagnostics.engine import analyse
from tests import oracle as O


def run_with_map(data, registers, fmt="rtu", unit=1, **kw):
    regmap = load_map_obj(O.map_obj(registers, unit=unit))
    return list(
        analyse(data, content_format=fmt, regmap=regmap, **kw)
    )


def read_pair(data: bytes, *, func: int = 3, address: int = 0, quantity: int = 1, unit: int = 1):
    req = O.read_request(unit=unit, func=func, address=address, quantity=quantity)
    resp = O.read_response(unit=unit, func=func, data=data)
    return req + resp


def test_V01_uint16_ffff_scale_1():
    """V-01 normal | uint16 0xFFFF at scale 1 -> 65535 in engineering units."""
    regs = [{"address": 40001, "type": "uint16", "scale": 1, "unit": "rpm"}]
    frames = run_with_map(read_pair(bytes.fromhex("FF FF")), regs)
    assert frames[0].code == "OK"
    assert frames[1].code == "OK"
    assert frames[1].decoded == [{
        "address": 40001, "type": "uint16", "raw": "0xFFFF", "value": 65535,
        "unit": "rpm", "scale": 1,
    }]


def test_V02_int16_ffff_minus_one():
    """V-02 normal | int16 0xFFFF -> -1."""
    regs = [{"address": 40001, "type": "int16", "scale": 1, "unit": "degC"}]
    frames = run_with_map(read_pair(bytes.fromhex("FF FF")), regs)
    assert frames[1].code == "OK"
    assert frames[1].decoded[0]["value"] == -1
    assert frames[1].decoded[0]["raw"] == "0xFFFF"


def test_V03_float32_nan_is_not_finite():
    """V-03 malformed | float32 0x7FC00000 (NaN) -> E_VALUE_NOT_FINITE."""
    regs = [{"address": 40001, "type": "float32", "word_order": "ABCD", "scale": 1, "unit": "bar"}]
    frames = run_with_map(read_pair(bytes.fromhex("7F C0 00 00"), quantity=2), regs)
    assert frames[1].code == "E_VALUE_NOT_FINITE"
    assert frames[1].verdict == "error"
    assert frames[1].decoded[0]["value"] is None


def test_V04_float32_subnormal_flagged():
    """V-04 ambiguous | float32 subnormal 0x00000001 -> decoded and flagged W_SUBNORMAL."""
    regs = [{"address": 40001, "type": "float32", "word_order": "ABCD", "scale": 1, "unit": ""}]
    frames = run_with_map(read_pair(bytes.fromhex("00 00 00 01"), quantity=2), regs)
    frame = frames[1]
    assert frame.code == "W_SUBNORMAL"
    assert frame.verdict == "warning"
    expected = 1.401298464324817e-45  # 2**-149, the smallest positive float32
    assert math.isclose(frame.decoded[0]["value"], expected, rel_tol=1e-6)


def test_V05_float32_cdab_word_order_same_value_as_abcd():
    """V-05 normal | float32 in CDAB word order per the map -> same value as ABCD."""
    # 1.5f in IEEE 754 binary32 is 0x3FC00000: bytes A B C D = 3F C0 00 00.
    # CDAB transmits the two 16-bit registers swapped: 00 00 3F C0.
    regs_abcd = [{"address": 40001, "type": "float32", "word_order": "ABCD", "scale": 1, "unit": ""}]
    regs_cdab = [{"address": 40001, "type": "float32", "word_order": "CDAB", "scale": 1, "unit": ""}]
    f_abcd = run_with_map(read_pair(bytes.fromhex("3F C0 00 00"), quantity=2), regs_abcd)[1]
    f_cdab = run_with_map(read_pair(bytes.fromhex("00 00 3F C0"), quantity=2), regs_cdab)[1]
    assert f_abcd.code == "OK" and f_cdab.code == "OK"
    assert f_abcd.decoded[0]["value"] == 1.5
    assert f_cdab.decoded[0]["value"] == 1.5


def test_V06_32bit_value_at_odd_offset_no_aligned_entry():
    """V-06 malformed | 32-bit value starting at an odd register offset -> E_MAP_UNKNOWN_REF."""
    regs = [{"address": 40001, "type": "uint32", "word_order": "ABCD", "scale": 1, "unit": ""}]
    # Request reads one register at offset 1 (address 40002), the second half of the 32-bit entry.
    data = bytes.fromhex("00 0A")
    frames = run_with_map(
        read_pair(data, address=1, quantity=1), regs
    )
    assert frames[1].code == "E_MAP_UNKNOWN_REF"
    assert frames[1].decoded == []


def test_V07_raw_value_scaled_past_map_maximum():
    """V-07 malformed | Raw value scaled past the map maximum -> E_VALUE_RANGE."""
    regs = [{"address": 40001, "type": "uint16", "scale": 0.1, "unit": "bar", "min": 0, "max": 10}]
    # 0x00C8 = 200, scaled 0.1 -> 20.0 bar, above the 10 bar maximum.
    frames = run_with_map(read_pair(bytes.fromhex("00 C8")), regs)
    assert frames[1].code == "E_VALUE_RANGE"
    assert frames[1].decoded[0]["value"] == pytest.approx(20.0)


def test_V08_address_absent_from_map():
    """V-08 malformed | Address absent from the register map -> E_MAP_UNKNOWN_REF."""
    regs = [{"address": 40001, "type": "uint16", "scale": 1, "unit": ""}]
    frames = run_with_map(read_pair(bytes.fromhex("00 0A"), address=9, quantity=1), regs)
    assert frames[1].code == "E_MAP_UNKNOWN_REF"
    assert "40010" in frames[1].message


def test_V09_duplicate_address_map_rejected_before_parsing():
    """V-09 malformed | Register map with a duplicate address -> E_MAP_INVALID."""
    regs = [
        {"address": 40001, "type": "uint16", "scale": 1},
        {"address": 40001, "type": "int16", "scale": 1},
    ]
    with pytest.raises(MapInvalidError) as exc:
        load_map_obj(O.map_obj(regs))
    assert exc.value.code == "E_MAP_INVALID"
    assert "Duplicate" in exc.value.message

    # A 32-bit entry at an odd register offset is also invalid.
    odd = [{"address": 40002, "type": "uint32", "scale": 1}]
    with pytest.raises(MapInvalidError) as exc2:
        load_map_obj(O.map_obj(odd))
    assert exc2.value.code == "E_MAP_INVALID"
