"""Length and quantity rules — DESIGN_SPEC §7, cases L-01 to L-08."""
from __future__ import annotations

from framewright.diagnostics.engine import analyse
from tests import oracle as O


def run(data, fmt="rtu", **kw):
    return list(analyse(data, content_format=fmt, **kw))


def test_L01_read_request_with_quantity_zero():
    """L-01 malformed | Read request with quantity 0 -> E_QUANTITY_ZERO."""
    frame = O.H(O.PUBLISHED["quantity_zero"])
    frames = run(frame)
    assert frames[0].code == "E_QUANTITY_ZERO"
    assert "E_QUANTITY_OVER_LIMIT" not in [f.code for f in frames]


def test_L02_read_holding_registers_quantity_126():
    """L-02 malformed | Read holding registers with quantity 126 -> E_QUANTITY_OVER_LIMIT."""
    frame = O.read_request(unit=1, func=3, address=0, quantity=126)
    frames = run(frame)
    assert frames[0].code == "E_QUANTITY_OVER_LIMIT"
    assert "quantity_exceeds_function_limit" in frames[0].hints


def test_L03_read_coils_quantity_2001():
    """L-03 malformed | Read coils with quantity 2001 -> E_QUANTITY_OVER_LIMIT."""
    frame = O.read_request(unit=1, func=1, address=0, quantity=2001)
    frames = run(frame)
    assert frames[0].code == "E_QUANTITY_OVER_LIMIT"


def test_L04_write_multiple_registers_quantity_124():
    """L-04 malformed | Write multiple registers with quantity 124 -> E_QUANTITY_OVER_LIMIT."""
    # Byte count 0 keeps the frame short: the quantity rule is isolated from the
    # 248-byte payload that would make the ADU exceed the 256-byte RTU ceiling.
    body = bytes.fromhex("00 00 00 7C 00")
    frame = O.rtu(1, 0x10, body)
    frames = run(frame)
    assert frames[0].code == "E_QUANTITY_OVER_LIMIT"


def test_L05_response_byte_count_3_for_two_registers():
    """L-05 malformed | Response byte count 3 for two registers -> E_BYTE_COUNT_MISMATCH."""
    req = O.read_request(unit=1, func=3, address=0, quantity=2)
    resp = O.rtu(1, 0x03, bytes.fromhex("03 00 0A 00"))
    frames = run(req + resp)
    assert frames[0].code == "OK"
    assert frames[1].kind == "response"
    assert frames[1].code == "E_BYTE_COUNT_MISMATCH"


def test_L06_coil_response_byte_count_1_for_nine_coils():
    """L-06 malformed | Coil response byte count 1 for nine coils -> E_BYTE_COUNT_MISMATCH."""
    req = O.read_request(unit=1, func=1, address=0, quantity=9)
    resp = O.rtu(1, 0x01, bytes.fromhex("01 FF"))
    frames = run(req + resp)
    assert frames[0].code == "OK"
    assert frames[1].kind == "response"
    assert frames[1].code == "E_BYTE_COUNT_MISMATCH"


def test_L07_response_declares_four_data_bytes_three_present():
    """L-07 malformed | Response declares four data bytes, three present -> E_TRUNCATED_PDU."""
    req = O.read_request(unit=1, func=3, address=0, quantity=2)
    truncated = bytes.fromhex("01 03 04 00 0A 00 0B")
    frames = run(req + truncated)
    assert frames[0].code == "OK"
    assert frames[1].code == "E_TRUNCATED_PDU"


def test_L08_fixed_length_request_with_one_byte_padding():
    """L-08 ambiguous | Fixed-length request with one byte of padding -> accepted, padding reported."""
    frame = O.H(O.PUBLISHED["read2"])
    frames = run(frame + b"\x00")
    assert frames[0].code == "OK"
    assert frames[1].code == "E_TRAILING_BYTES"
