"""Red-team sessions, written the way an unfriendly judge would type (DESIGN_SPEC §8.3).

Four buckets: empty, malformed, huge, ambiguous.
"""
from __future__ import annotations

import os

import pytest

from framewright.capture import CaptureError, parse_capture_bytes, read_capture
from framewright.cli import main
from framewright.diagnostics.engine import analyse
from tests import oracle as O

REQ = O.H(O.PUBLISHED["read2"])
RESP = O.H(O.PUBLISHED["response2"])


def run(data, fmt="auto", **kw):
    return list(analyse(data, content_format=fmt, **kw))


# ---------------------------------------------------------------- empty bucket
def test_redteam_empty_zero_byte_file(tmp_path, capsys):
    path = tmp_path / "zero.hex"
    path.write_bytes(b"")
    assert main(["parse", str(path)]) == 1
    assert "E_EMPTY" in capsys.readouterr().out


def test_redteam_empty_whitespace_only_file(tmp_path):
    cap = parse_capture_bytes(b"   \n\t\n  \n")
    assert cap.data == b""
    frames = run(cap.data, "rtu")
    assert frames[0].code == "E_EMPTY"


def test_redteam_empty_missing_path_exit_two(tmp_path, capsys):
    assert main(["parse", str(tmp_path / "nope.hex")]) == 2
    assert "E_IO" in capsys.readouterr().err


def test_redteam_empty_directory_exit_two(tmp_path, capsys):
    assert main(["parse", str(tmp_path)]) == 2
    assert "E_IO" in capsys.readouterr().err


# ------------------------------------------------------------ malformed bucket
def test_redteam_malformed_random_bytes_never_crash():
    for seed in range(250):
        data = os.urandom(1 + (seed * 37) % 257)
        frames = run(data, "rtu")
        assert frames
        codes = {f.code for f in frames}
        assert all(c.startswith(("E_", "W_", "OK")) for c in codes)


def test_redteam_malformed_valid_frame_cut_at_every_offset():
    for base in (REQ, RESP):
        for cut in range(1, len(base)):
            frames = run(base[:cut], "rtu")
            assert all(f.verdict == "error" for f in frames)


def test_redteam_malformed_two_fields_corrupted_at_once():
    frame = bytearray(O.read_request(unit=1, func=3, address=0, quantity=2))
    frame[2] ^= 0xFF   # address high byte
    frame[4] ^= 0x80   # quantity high byte
    frames = run(bytes(frame), "rtu")
    assert frames[0].code == "E_CRC"
    assert "E_QUANTITY_OVER_LIMIT" not in [f.code for f in frames]  # integrity outranks function/semantics


# ---------------------------------------------------------------- huge bucket
def test_redteam_huge_generated_capture_of_200k_bytes():
    data = REQ * 25_000  # 200,000 bytes, 25,000 frames
    n = 0
    for frame in analyse(data, content_format="rtu"):
        assert frame.code == "OK"
        n += 1
    assert n == 25_000


def test_redteam_huge_one_very_long_hex_line():
    text = (" " + REQ.hex(" ").upper()) * 20_000 + "\n"
    cap = parse_capture_bytes(text.encode("ascii"))
    count = sum(1 for _ in analyse(cap.data, content_format="rtu"))
    assert count == 20_000


def test_redteam_huge_truncated_mbap_length_300():
    frame = O.tcp(0x0001, 1, 3, bytes.fromhex("00 00 00 02"), length=300)
    frames = run(frame, "tcp")
    assert frames[0].code == "E_LENGTH_OVER_LIMIT"


# ----------------------------------------------------------- ambiguous bucket
def test_redteam_ambiguous_rtu_bytes_declared_as_tcp():
    # 11 03 00 6B 00 03 76 87 read as MBAP: protocol 0x006B, and the bytes validate as RTU.
    frames = run(O.H(O.PUBLISHED["spec_example"]), "tcp")
    assert frames[0].code == "E_PROTOCOL_ID"
    assert "looks_like_rtu" in frames[0].hints


def test_redteam_ambiguous_hex_without_spaces_and_two_frames_no_gap():
    text = (REQ + RESP).hex().upper() + "\n"
    cap = parse_capture_bytes(text.encode("ascii"))
    frames = run(cap.data, "rtu")
    assert [f.code for f in frames] == ["OK", "OK"]


def test_redteam_ambiguous_crc_byte_order_swapped_in_demo_capture():
    swapped = bytearray(RESP)
    swapped[-2], swapped[-1] = swapped[-1], swapped[-2]
    frames = run(REQ + bytes(swapped), "rtu")
    assert frames[1].code == "E_CRC"
    assert "swap_crc_bytes" in frames[1].hints


def test_redteam_ambiguous_ascii_frame_as_hex_text_of_bytes():
    # The same ASCII frame given as hex text (bytes 3A 31 31 ... 0D 0A)
    text = O.hex_text([O.H(O.PUBLISHED["ascii_example"])])
    cap = parse_capture_bytes(text.encode("ascii"))
    frames = run(cap.data, "auto")
    assert frames[0].code == "OK"
    assert frames[0].format == "ascii"
