"""Exception replies — DESIGN_SPEC §7, cases X-01 to X-04."""
from __future__ import annotations

from framewright.diagnostics.engine import analyse
from tests import oracle as O


def run(data, fmt="rtu", **kw):
    return list(analyse(data, content_format=fmt, **kw))


def test_X01_exception_0x83_code_02_accepted():
    """X-01 normal | 0x83 with exception code 02 -> accepted."""
    frames = run(O.H(O.PUBLISHED["exception02"]))
    assert frames[0].code == "OK"
    assert frames[0].kind == "exception"
    assert frames[0].function == 0x83


def test_X02_exception_code_09_unknown():
    """X-02 malformed | 0x83 with exception code 09 -> E_EXCEPTION_CODE_UNKNOWN."""
    frame = O.rtu(1, 0x83, bytes([0x09]))
    frames = run(frame)
    assert frames[0].kind == "exception"
    assert frames[0].code == "E_EXCEPTION_CODE_UNKNOWN"


def test_X03_exception_pdu_with_third_byte():
    """X-03 malformed | Exception PDU carrying a third byte -> E_EXCEPTION_PAYLOAD."""
    frame = O.rtu(1, 0x83, bytes([0x02, 0x00]))
    frames = run(frame)
    assert frames[0].kind == "exception"
    assert frames[0].code == "E_EXCEPTION_PAYLOAD"


def test_X04_exception_flag_on_function_zero_is_reserved():
    """X-04 malformed | 0x80 alone, exception flag on function 0 -> E_FUNC_RESERVED."""
    frame = O.rtu(1, 0x80, b"")
    frames = run(frame)
    assert frames[0].code == "E_FUNC_RESERVED"
    assert frames[0].verdict == "error"
