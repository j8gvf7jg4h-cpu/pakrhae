"""Addressing — DESIGN_SPEC §7, cases A-01 to A-06."""
from __future__ import annotations

from framewright.diagnostics.engine import analyse
from tests import oracle as O


def run(data, fmt="rtu", **kw):
    return list(analyse(data, content_format=fmt, **kw))


def test_A01_unit_one_accepted():
    """A-01 normal | Unit id 1 -> accepted."""
    frames = run(O.read_request(unit=1))
    assert frames[0].code == "OK" and frames[0].unit == 1


def test_A02_unit_247_highest_valid_accepted():
    """A-02 normal | Unit id 247 (highest valid) -> accepted."""
    frames = run(O.read_request(unit=247))
    assert frames[0].code == "OK" and frames[0].unit == 247


def test_A03_unit_248_outside_range():
    """A-03 malformed | Unit id 248 -> E_UNIT_RANGE."""
    frames = run(O.read_request(unit=248))
    assert frames[0].code == "E_UNIT_RANGE"
    assert frames[0].verdict == "error"


def test_A04_broadcast_request_is_warning_only():
    """A-04 ambiguous | Broadcast request, unit id 0 -> accepted with W_UNIT_BROADCAST."""
    frame = O.rtu(0, 0x06, bytes.fromhex("00 0A 00 01"))
    frames = run(frame)
    assert frames[0].code == "W_UNIT_BROADCAST"
    assert frames[0].verdict == "warning"
    assert frames[0].kind == "request"


def test_A05_response_with_unit_zero_is_error():
    """A-05 malformed | Response frame with unit id 0 -> E_UNIT_BROADCAST_RESPONSE."""
    frame = O.rtu(0, 0x03, bytes.fromhex("04 00 0A 00 0B"))
    frames = run(frame)
    assert frames[0].kind == "response"
    assert frames[0].code == "E_UNIT_BROADCAST_RESPONSE"
    assert frames[0].verdict == "error"


def test_A06_response_unit_differs_from_request():
    """A-06 malformed | Response unit id differs from the request it answers -> E_UNIT_MISMATCH."""
    req = O.read_request(unit=1)
    resp = O.read_response(unit=2, data=bytes.fromhex("00 0A 00 0B"))
    frames = run(req + resp)
    assert frames[0].code == "OK"
    assert frames[1].kind == "response"
    assert frames[1].code == "E_UNIT_MISMATCH"
