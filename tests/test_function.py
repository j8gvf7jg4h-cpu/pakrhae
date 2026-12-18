"""Function codes — DESIGN_SPEC §7, cases U-01 to U-07."""
from __future__ import annotations

from framewright.diagnostics.engine import analyse
from tests import oracle as O


def run(data, fmt="rtu", **kw):
    return list(analyse(data, content_format=fmt, **kw))


def test_U01_read_coils_request_and_response():
    """U-01 normal | Function 01 read coils request and response -> accepted."""
    req = O.rtu(1, 0x01, bytes.fromhex("00 00 00 0A"))
    resp = O.rtu(1, 0x01, bytes.fromhex("02 FF 03"))
    frames = run(req + resp)
    assert [f.code for f in frames] == ["OK", "OK"]
    assert [f.kind for f in frames] == ["request", "response"]
    assert frames[1].values == bytes.fromhex("FF 03")


def test_U02_supported_functions_round_trip():
    """U-02 normal | Functions 03, 04, 05, 06, 15, 16 round trip -> accepted."""
    pairs = []
    # 03 read holding registers, 2 registers
    pairs.append((
        O.rtu(1, 0x03, bytes.fromhex("00 00 00 02")),
        O.rtu(1, 0x03, bytes.fromhex("04 00 0A 00 0B")),
    ))
    # 04 read input registers, 2 registers
    pairs.append((
        O.rtu(1, 0x04, bytes.fromhex("00 00 00 02")),
        O.rtu(1, 0x04, bytes.fromhex("04 00 0A 00 0B")),
    ))
    # 05 write single coil ON (0xFF00)
    pairs.append((
        O.rtu(1, 0x05, bytes.fromhex("00 00 FF 00")),
        O.rtu(1, 0x05, bytes.fromhex("00 00 FF 00")),
    ))
    # 06 write single register
    pairs.append((
        O.rtu(1, 0x06, bytes.fromhex("00 0A 00 01")),
        O.rtu(1, 0x06, bytes.fromhex("00 0A 00 01")),
    ))
    # 15 write multiple coils: 10 coils, byte count 2
    pairs.append((
        O.rtu(1, 0x0F, bytes.fromhex("00 00 00 0A 02 FF 03")),
        O.rtu(1, 0x0F, bytes.fromhex("00 00 00 0A")),
    ))
    # 16 write multiple registers: 2 registers, byte count 4
    pairs.append((
        O.rtu(1, 0x10, bytes.fromhex("00 00 00 02 04 00 0A 00 0B")),
        O.rtu(1, 0x10, bytes.fromhex("00 00 00 02")),
    ))
    for req, resp in pairs:
        frames = run(req + resp)
        assert len(frames) == 2
        assert [f.code for f in frames] == ["OK", "OK"], (frames[0].code, frames[1].code)
        assert frames[0].kind == "request"
        assert frames[1].kind == "response"


def test_U03_function_07_named_out_of_scope():
    """U-03 ambiguous | Function 07 read exception status -> E_FUNC_UNSUPPORTED, not corruption."""
    frame = O.rtu(1, 0x07, b"")
    frames = run(frame)
    assert frames[0].code == "E_FUNC_UNSUPPORTED"
    assert frames[0].verdict == "error"


def test_U04_function_0x41_without_exception_flag_is_unknown():
    """U-04 malformed | Function 0x41 without the exception flag -> E_FUNC_UNKNOWN."""
    frame = O.rtu(1, 0x41, bytes.fromhex("00 00 00 01"))
    frames = run(frame)
    assert frames[0].code == "E_FUNC_UNKNOWN"


def test_U05_function_zero_is_reserved():
    """U-05 malformed | Function 0x00 -> E_FUNC_RESERVED."""
    frame = O.rtu(1, 0x00, b"\x00\x00")
    frames = run(frame)
    assert frames[0].code == "E_FUNC_RESERVED"


def test_U06_function_0x2B_encapsulated_interface_out_of_scope():
    """U-06 ambiguous | Function 0x2B encapsulated interface -> E_FUNC_UNSUPPORTED."""
    frame = O.rtu(1, 0x2B, bytes.fromhex("0E 01 00"))
    frames = run(frame)
    assert frames[0].code == "E_FUNC_UNSUPPORTED"


def test_U07_exception_response_0x83_code_02_accepted():
    """U-07 normal | Exception response 0x83 with code 02 -> accepted as an exception reply."""
    frames = run(O.H(O.PUBLISHED["exception02"]))
    assert frames[0].code == "OK"
    assert frames[0].kind == "exception"
    assert frames[0].verdict == "ok"
    codes = [f.value for f in frames[0].fields if f.name == "exception_code"]
    assert codes == [2]
