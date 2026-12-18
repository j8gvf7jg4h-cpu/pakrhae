"""Framing — DESIGN_SPEC §7, cases F-01 to F-11."""
from __future__ import annotations

from framewright.diagnostics.engine import analyse
from tests import oracle as O


def run(data, fmt="rtu", **kw):
    return list(analyse(data, content_format=fmt, **kw))


def codes(frames):
    return [f.code for f in frames]


def test_F01_valid_rtu_request_is_clean():
    """F-01 normal | Valid 8-byte RTU read-holding-registers request, unit 1 -> OK."""
    frames = run(O.H(O.PUBLISHED["read2"]))
    assert len(frames) == 1
    f = frames[0]
    assert f.code == "OK"
    assert f.verdict == "ok"
    assert f.unit == 1
    assert f.function == 3
    assert f.kind == "request"
    assert f.offset == 0 and f.length == 8


def test_F02_zero_byte_capture_is_E_EMPTY():
    """F-02 empty | Zero-byte capture file -> no parsed frames; explicit empty verdict."""
    frames = run(b"")
    assert len(frames) == 1
    assert frames[0].code == "E_EMPTY"
    assert frames[0].verdict == "error"
    assert frames[0].length == 0


def test_F03_one_byte_is_E_TRUNCATED_MIN():
    """F-03 malformed | One byte only (0x01) -> E_TRUNCATED_MIN."""
    frames = run(bytes([0x01]))
    assert codes(frames) == ["E_TRUNCATED_MIN"]
    assert frames[0].length == 1


def test_F04_three_bytes_is_E_TRUNCATED_MIN():
    """F-04 malformed | Three bytes, below the 4-byte RTU minimum -> E_TRUNCATED_MIN."""
    frames = run(bytes([0x01, 0x02, 0x03]))
    assert codes(frames) == ["E_TRUNCATED_MIN"]
    assert frames[0].length == 3


def test_F05_valid_request_missing_last_byte_is_E_TRUNCATED_PDU():
    """F-05 malformed | Valid request with its last byte missing -> E_TRUNCATED_PDU."""
    frame = O.H(O.PUBLISHED["read2"])
    frames = run(frame[:-1])
    assert len(frames) == 1
    assert frames[0].code == "E_TRUNCATED_PDU"
    assert frames[0].verdict == "error"
    assert frames[0].unit == 1 and frames[0].function == 3


def test_F06_valid_frame_followed_by_stray_byte():
    """F-06 ambiguous | Valid frame followed by one stray byte -> frame accepted, stray reported."""
    frame = O.H(O.PUBLISHED["read2"])
    frames = run(frame + b"\x99")
    assert len(frames) == 2
    assert frames[0].code == "OK"
    assert frames[1].code == "E_TRAILING_BYTES"
    assert frames[1].offset == 8 and frames[1].length == 1


def test_F07_two_valid_frames_back_to_back():
    """F-07 normal | Two valid frames back to back, no timestamps -> 2 frames, both clean."""
    req = O.H(O.PUBLISHED["read2"])
    resp = O.H(O.PUBLISHED["response2"])
    frames = run(req + resp)
    assert len(frames) == 2
    assert codes(frames) == ["OK", "OK"]
    assert [f.kind for f in frames] == ["request", "response"]


def test_F08_forty_byte_stream_holds_five_valid_frames():
    """F-08 normal | 40-byte stream holding five valid frames -> 5 frames, all clean."""
    req = O.H(O.PUBLISHED["read2"])
    frames = run(req * 5)
    assert len(frames) == 5
    assert codes(frames) == ["OK"] * 5
    assert [f.offset for f in frames] == [0, 8, 16, 24, 32]


def test_F09_junk_prefix_before_valid_frame_is_E_SYNC_LOSS_then_recovery():
    """F-09 ambiguous | Junk prefix of 5 bytes before a valid frame -> sync loss at 0, frame recovered."""
    junk = bytes.fromhex("DE AD BE EF 00")
    req = O.H(O.PUBLISHED["read2"])
    frames = run(junk + req)
    assert len(frames) == 2
    assert frames[0].code == "E_SYNC_LOSS"
    assert frames[0].offset == 0 and frames[0].length == 5
    assert frames[1].code == "OK"
    assert frames[1].offset == 5 and frames[1].length == 8


def test_F10_ascii_frame_without_leading_colon():
    """F-10 malformed | ASCII frame without its leading colon -> E_ASCII_FRAME."""
    data = b"1103006B00037E\r\n"
    frames = run(data, fmt="ascii")
    assert codes(frames) == ["E_ASCII_FRAME"]
    assert "start delimiter" in frames[0].message and ":" in frames[0].message
    # auto-detection also recognises ASCII text without the colon
    auto = run(data, fmt="auto")
    assert codes(auto) == ["E_ASCII_FRAME"]


def test_F11_ascii_frame_without_crlf_terminator():
    """F-11 malformed | ASCII frame without the CRLF terminator -> E_ASCII_FRAME."""
    data = b":1103006B00037E"
    frames = run(data, fmt="ascii")
    assert codes(frames) == ["E_ASCII_FRAME"]
    assert "terminator" in frames[0].message
