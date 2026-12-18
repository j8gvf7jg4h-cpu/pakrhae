"""Modbus TCP / MBAP header — DESIGN_SPEC §7, cases T-01 to T-10."""
from __future__ import annotations

from framewright.diagnostics.engine import analyse
from tests import oracle as O


def run(data, fmt="tcp", **kw):
    return list(analyse(data, content_format=fmt, **kw))


def finding_codes(frame):
    return {f.code for f in frame.findings}


def test_T01_valid_mbap_header_plus_read_request():
    """T-01 normal | Valid MBAP header plus read request -> accepted."""
    frame = O.tcp(0x0001, 1, 0x03, bytes.fromhex("00 00 00 02"))
    frames = run(frame)
    assert len(frames) == 1
    assert frames[0].code == "OK"
    assert frames[0].transaction == 1
    assert frames[0].unit == 1
    assert frames[0].function == 3
    assert frames[0].kind == "request"
    # --format auto must also recognise the MBAP header
    auto = run(frame, fmt="auto")
    assert auto[0].code == "OK"
    assert auto[0].format == "tcp"


def test_T02_protocol_identifier_one():
    """T-02 malformed | Protocol identifier 1 -> E_PROTOCOL_ID."""
    frame = O.tcp(0x0001, 1, 0x03, bytes.fromhex("00 00 00 02"), protocol=1)
    frames = run(frame)
    assert frames[0].code == "E_PROTOCOL_ID"
    assert frames[0].verdict == "error"


def test_T03_length_field_6_with_8_bytes_present():
    """T-03 malformed | Length field 6 with 8 bytes present -> E_LENGTH_DECLARED_MISMATCH."""
    # 6-byte prefix + unit(1) + PDU(7) = 14 bytes; the length field declares 6
    # (unit + 5 PDU bytes), so two bytes follow the declared frame.
    pdu = bytes.fromhex("03 04 00 0A 00 0B FF")
    frame = (
        (0x0001).to_bytes(2, "big")
        + b"\x00\x00"
        + (6).to_bytes(2, "big")
        + bytes([1])
        + pdu
    )
    assert len(frame) - 6 == 8
    frames = run(frame)
    assert frames[0].code == "E_LENGTH_DECLARED_MISMATCH"
    assert "E_LENGTH_DECLARED_MISMATCH" in finding_codes(frames[0])


def test_T04_length_field_8_with_6_bytes_present():
    """T-04 malformed | Length field 8 with 6 bytes present -> E_TRUNCATED_PDU."""
    frame = O.tcp(0x0001, 1, 0x03, bytes.fromhex("00 00 00 02"), length=8)
    assert len(frame) - 6 == 6
    frames = run(frame)
    assert frames[0].code == "E_TRUNCATED_PDU"


def test_T05_length_field_300_over_limit():
    """T-05 huge | Length field 300 -> E_LENGTH_OVER_LIMIT."""
    frame = O.tcp(0x0001, 1, 0x03, bytes.fromhex("00 00 00 02"), length=300)
    frames = run(frame)
    assert frames[0].code == "E_LENGTH_OVER_LIMIT"


def test_T06_same_transaction_id_twice():
    """T-06 ambiguous | Same transaction id twice in one capture -> W_TXN_REUSED, both parsed."""
    f1 = O.tcp(0x0007, 1, 0x03, bytes.fromhex("00 00 00 02"))
    f2 = O.tcp(0x0007, 1, 0x03, bytes.fromhex("00 01 00 02"))
    frames = run(f1 + f2)
    assert len(frames) == 2
    assert frames[0].code == "OK"
    assert frames[1].code == "W_TXN_REUSED"
    assert frames[1].verdict == "warning"
    assert frames[1].kind == "request"


def test_T07_transaction_ids_out_of_order_accepted():
    """T-07 normal | Transaction ids out of order -> accepted."""
    f1 = O.tcp(0x0005, 1, 0x03, bytes.fromhex("00 00 00 02"))
    f2 = O.tcp(0x0002, 1, 0x03, bytes.fromhex("00 01 00 02"))
    frames = run(f1 + f2)
    assert [f.code for f in frames] == ["OK", "OK"]
    assert [f.transaction for f in frames] == [5, 2]


def test_T08_unit_id_zero_over_tcp_is_warning():
    """T-08 ambiguous | Unit id 0 over TCP -> W_UNIT_ZERO_TCP, flagged not fatal."""
    frame = O.tcp(0x0001, 0, 0x03, bytes.fromhex("00 00 00 02"))
    frames = run(frame)
    assert frames[0].code == "W_UNIT_ZERO_TCP"
    assert frames[0].verdict == "warning"
    assert frames[0].kind == "request"


def test_T09_mbap_header_with_no_pdu():
    """T-09 malformed | MBAP header with no PDU -> E_TRUNCATED_PDU."""
    frame = (
        (0x0001).to_bytes(2, "big")
        + b"\x00\x00"
        + (1).to_bytes(2, "big")
        + bytes([1])
    )
    assert len(frame) == 7
    frames = run(frame)
    assert frames[0].code == "E_TRUNCATED_PDU"


def test_T10_rtu_frame_fed_to_tcp_reader():
    """T-10 ambiguous | RTU frame fed to the TCP reader -> E_PROTOCOL_ID with RTU hypothesis."""
    rtu_frame = O.H(O.PUBLISHED["spec_example"])  # 11 03 00 6B 00 03 76 87
    frames = run(rtu_frame)
    assert frames[0].code == "E_PROTOCOL_ID"
    assert "looks_like_rtu" in frames[0].hints
