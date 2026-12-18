"""Timing — DESIGN_SPEC §7, cases M-01 to M-06."""
from __future__ import annotations

from framewright.capture import parse_capture_bytes
from framewright.diagnostics.engine import analyse, timing_info
from tests import oracle as O

BAUD_9600 = 9600
CHAR_9600 = 11.0 / BAUD_9600 * 1000.0       # 1.145833... ms per character
T35_9600 = 3.5 * CHAR_9600                   # 4.010416... ms silent interval
FRAME8 = O.H(O.PUBLISHED["read2"])
FRAME8_MS = 8 * CHAR_9600


def timed_capture(records: list[dict]):
    return parse_capture_bytes(O.jsonl_text(records).encode("utf-8"))


def run_capture(cap, fmt="rtu", baud=BAUD_9600):
    return list(
        analyse(cap.data, content_format=fmt, timestamps=cap.timestamps, baud=baud)
    )


def test_M01_interframe_gap_4_0ms_at_9600_is_W_TIMING_GAP():
    """M-01 ambiguous | Inter-frame gap 4.0 ms at 9600 baud (3.5 chars = 4.01 ms) -> W_TIMING_GAP."""
    assert T35_9600 > 4.0
    cap = timed_capture([
        {"bytes_hex": FRAME8.hex(), "ts": 0.0},
        {"bytes_hex": FRAME8.hex(), "ts": FRAME8_MS + 4.0},
    ])
    frames = run_capture(cap)
    assert len(frames) == 2
    assert frames[0].code == "OK"
    assert frames[1].code == "W_TIMING_GAP"
    assert frames[1].verdict == "warning"
    assert "gap_below_silent_interval" in frames[1].hints


def test_M02_interframe_gap_4_2ms_at_9600_is_ok():
    """M-02 normal | Inter-frame gap 4.2 ms at 9600 baud -> above the silent interval -> OK."""
    cap = timed_capture([
        {"bytes_hex": FRAME8.hex(), "ts": 0.0},
        {"bytes_hex": FRAME8.hex(), "ts": FRAME8_MS + 4.2},
    ])
    frames = run_capture(cap)
    assert [f.code for f in frames] == ["OK", "OK"]


def test_M03_byte_gap_2_0ms_inside_frame_is_W_TIMING_GAP():
    """M-03 malformed | Byte gap 2.0 ms inside a frame at 9600 baud -> W_TIMING_GAP."""
    # Byte arrivals are continuous (one character time apart) except between
    # byte 3 and byte 4, where the gap is 2.0 ms (above t1.5 = 1.719 ms).
    normal = [i * CHAR_9600 for i in range(8)]
    byte_ts = normal[:4] + [normal[4] + 2.0] + [v + 2.0 for v in normal[5:]]
    cap = timed_capture([
        {"bytes_hex": FRAME8.hex(), "ts": 0.0, "byte_ts": byte_ts},
    ])
    frames = run_capture(cap)
    assert frames[0].code == "W_TIMING_GAP"
    assert frames[0].verdict == "warning"
    assert "byte 4" in frames[0].message


def test_M04_timestamps_run_backwards_mid_capture():
    """M-04 malformed | Timestamps that run backwards mid-capture -> W_TIMESTAMP_ORDER, frames still parsed."""
    cap = timed_capture([
        {"bytes_hex": FRAME8.hex(), "ts": 100.0},
        {"bytes_hex": FRAME8.hex(), "ts": 50.0},
    ])
    frames = run_capture(cap)
    assert len(frames) == 2
    assert frames[0].code == "OK"
    assert frames[1].code == "W_TIMESTAMP_ORDER"
    assert frames[1].verdict == "warning"
    assert frames[1].kind == "request"


def test_M05_gap_0_5ms_at_115200_is_ok():
    """M-05 ambiguous | Gap 0.5 ms at 115200 baud (3.5 chars = 0.33 ms) -> OK."""
    baud = 115200
    char = 11.0 / baud * 1000.0
    t35 = 3.5 * char
    assert t35 < 0.5
    cap = timed_capture([
        {"bytes_hex": FRAME8.hex(), "ts": 0.0},
        {"bytes_hex": FRAME8.hex(), "ts": 8 * char + 0.5},
    ])
    frames = run_capture(cap, baud=baud)
    assert [f.code for f in frames] == ["OK", "OK"]
    assert timing_info(cap.has_timestamps, baud)["checked"] is True


def test_M06_capture_without_timestamps_skips_timing_and_says_so():
    """M-06 normal | Capture without timestamps -> timing checks skipped and said so -> OK."""
    cap = parse_capture_bytes(O.hex_text([FRAME8, FRAME8]).encode("utf-8"))
    assert cap.has_timestamps is False
    frames = list(
        analyse(cap.data, content_format="rtu", timestamps=cap.timestamps, baud=BAUD_9600)
    )
    assert [f.code for f in frames] == ["OK", "OK"]
    info = timing_info(cap.has_timestamps, BAUD_9600)
    assert info["checked"] is False
    assert info["reason"] == "no timestamps in capture"
    # without --baud the reason names the missing baud rate instead
    assert timing_info(True, None)["checked"] is False
    assert "baud" in timing_info(True, None)["reason"]
