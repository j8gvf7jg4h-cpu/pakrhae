"""Input and capture formats — DESIGN_SPEC §7, cases I-01 to I-13."""
from __future__ import annotations

import json

import pytest

from framewright.capture import CaptureError, parse_capture_bytes, read_capture
from framewright.diagnostics.engine import analyse, summarize_frames, timing_info
from tests import oracle as O

FRAME = O.H(O.PUBLISHED["read2"])


def test_I01_hex_string_without_spaces():
    """I-01 ambiguous | Hex string without spaces -> parsed as byte pairs."""
    cap = parse_capture_bytes(b"010300000002C40B\n")
    assert cap.container == "hex"
    assert cap.data == FRAME
    frames = list(analyse(cap.data, content_format="rtu"))
    assert [f.code for f in frames] == ["OK"]


def test_I02_mixed_upper_and_lower_case_hex():
    """I-02 normal | Mixed upper and lower case hex -> accepted."""
    cap = parse_capture_bytes(b"01 03 00 00 00 02 c4 0B\n")
    assert cap.data == FRAME
    assert list(analyse(cap.data, content_format="rtu"))[0].code == "OK"


def test_I03_comment_lines_and_blank_lines_ignored():
    """I-03 normal | Comment lines and blank lines -> ignored, frames parsed."""
    text = b"# plant capture 2026-12-19\n\n01 03 00 00 00 02 C4 0B   # read 2 holding\n   \n# end\n"
    cap = parse_capture_bytes(text)
    assert cap.data == FRAME
    assert list(analyse(cap.data, content_format="rtu"))[0].code == "OK"


def test_I04_crlf_line_endings_accepted():
    """I-04 normal | CRLF line endings -> accepted."""
    cap = parse_capture_bytes(b"01 03 00 00 00 02 C4 0B\r\n01 03 04 00 0A 00 0B 9B F6\r\n")
    assert len(cap.data) == 17
    frames = list(analyse(cap.data, content_format="rtu"))
    assert [f.code for f in frames] == ["OK", "OK"]


def test_I05_utf8_byte_order_mark_rejected_with_offset():
    """I-05 malformed | UTF-8 byte-order mark at the start -> E_INPUT_ENCODING with offset."""
    raw = b"\xef\xbb\xbf01 03 00 00 00 02 C4 0B\n"
    with pytest.raises(CaptureError) as exc:
        parse_capture_bytes(raw)
    assert exc.value.code == "E_INPUT_ENCODING"
    assert exc.value.offset == 0
    assert "byte-order mark" in exc.value.message


def test_I06_utf16_capture_rejected_with_offset():
    """I-06 malformed | UTF-16 capture file -> E_INPUT_ENCODING with offset."""
    with_bom = ("01 03 00 00 00 02 C4 0B\n").encode("utf-16")
    with pytest.raises(CaptureError) as exc:
        parse_capture_bytes(with_bom)
    assert exc.value.code == "E_INPUT_ENCODING"
    assert exc.value.offset == 0
    without_bom = ("01 03 00 00 00 02 C4 0B\n").encode("utf-16-le")
    with pytest.raises(CaptureError) as exc2:
        parse_capture_bytes(without_bom)
    assert exc2.value.code == "E_INPUT_ENCODING"


def test_I07_invalid_hex_digit_reports_line_and_column():
    """I-07 malformed | Invalid hex digit G inside a line -> reported with line and column."""
    raw = b"# heading\n01 03 0G 00 00 02 C4 0B\n"
    with pytest.raises(CaptureError) as exc:
        parse_capture_bytes(raw)
    err = exc.value
    assert err.code == "E_INPUT_ENCODING"
    assert err.line == 2
    assert err.column == 8  # 'G' is the 8th character of line 2
    assert "'G'" in err.message


def test_I08_raw_binary_capture_from_serial_tap():
    """I-08 normal | Raw binary capture from a serial tap -> parsed as bytes."""
    cap = parse_capture_bytes(FRAME + O.H(O.PUBLISHED["response2"]))
    assert cap.container == "binary"
    frames = list(analyse(cap.data, content_format="auto"))
    assert [f.code for f in frames] == ["OK", "OK"]
    assert [f.format for f in frames] == ["rtu", "rtu"]


def test_I09_ten_megabyte_capture_streams_deterministically():
    """I-09 huge | 10 MB capture, 1.25 million frames -> streamed, bounded, deterministic."""
    count = 1_250_000
    data = FRAME * count
    assert len(data) == 10_000_000
    frames_seen = 0
    errors = 0
    for frame in analyse(data, content_format="rtu"):
        frames_seen += 1
        if frame.verdict != "ok":
            errors += 1
    assert frames_seen == count
    assert errors == 0

    # Determinism: the same head bytes produce byte-identical frame dictionaries twice.
    head = data[:8000]
    first = [json.dumps(f.to_dict(), sort_keys=True) for f in analyse(head, content_format="rtu")]
    second = [json.dumps(f.to_dict(), sort_keys=True) for f in analyse(head, content_format="rtu")]
    assert first == second
    assert len(first) == 1000


def test_I10_one_megabyte_hex_line():
    """I-10 huge | One 1 MB line of hex -> parsed without holding the report twice."""
    line = "01 03 00 00 00 02 C4 0B " * 62_500  # 25 chars * 62,500 = 1.56 MB of text, 500,000 bytes
    line = line.strip() + "\n"
    cap = parse_capture_bytes(line.encode("ascii"))
    assert len(cap.data) == 500_000
    count = 0
    for frame in analyse(cap.data, content_format="rtu"):
        assert frame.code == "OK"
        count += 1
    assert count == 62_500


def test_I11_jsonl_gateway_capture_with_timestamps():
    """I-11 normal | JSONL gateway capture with per-frame timestamps -> parsed with timing checks on."""
    records = [
        {"bytes_hex": FRAME.hex(), "ts": "2026-12-19T04:00:00.000+09:00", "direction": "request"},
        {"bytes_hex": O.H(O.PUBLISHED["response2"]).hex(), "ts": "2026-12-19T04:00:00.014+09:00",
         "direction": "response"},
    ]
    cap = parse_capture_bytes(O.jsonl_text(records).encode("utf-8"))
    assert cap.container == "jsonl"
    assert cap.has_timestamps is True
    frames = list(analyse(cap.data, content_format="rtu", timestamps=cap.timestamps, baud=9600))
    assert [f.code for f in frames] == ["OK", "OK"]
    assert [f.kind for f in frames] == ["request", "response"]
    assert frames[0].ts is not None and frames[1].ts is not None
    summary = summarize_frames(
        analyse(cap.data, content_format="rtu", timestamps=cap.timestamps, baud=9600),
        timing_info(cap.has_timestamps, 9600),
    )
    assert summary.timing["checked"] is True


def test_I12_missing_path_is_E_IO(tmp_path):
    """I-12 empty | Path that does not exist -> usage error, exit code 2, E_IO."""
    missing = tmp_path / "does_not_exist.hex"
    with pytest.raises(CaptureError) as exc:
        read_capture(str(missing))
    assert exc.value.code == "E_IO"


def test_I13_directory_given_instead_of_file(tmp_path):
    """I-13 empty | Directory given instead of a file -> usage error, exit code 2, E_IO."""
    with pytest.raises(CaptureError) as exc:
        read_capture(str(tmp_path))
    assert exc.value.code == "E_IO"
    assert "directory" in exc.value.message
