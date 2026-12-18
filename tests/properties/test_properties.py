"""Generative and property checks — DESIGN_SPEC §7, cases P-01 to P-08."""
from __future__ import annotations

import concurrent.futures
import io
import json
import random
import socket
import tracemalloc

import pytest

from framewright.capture import parse_capture_bytes
from framewright.codec import get_codec
from framewright.codec.base import RawSlice
from framewright.diagnostics.engine import analyse, summarize_frames, timing_info
from framewright.model import CaptureInfo
from framewright.report import render_json_dict, stream_json
from tests import oracle as O

REQ = O.H(O.PUBLISHED["read2"])
RESP = O.H(O.PUBLISHED["response2"])
EXC = O.H(O.PUBLISHED["exception02"])
ASCII = O.H(O.PUBLISHED["ascii_example"])
TCP = O.tcp(0x0001, 1, 0x03, bytes.fromhex("00 00 00 02"))


def report_json(data: bytes, fmt: str = "auto") -> str:
    frames = list(analyse(data, content_format=fmt))
    summary = summarize_frames(
        analyse(data, content_format=fmt), timing_info(False, None)
    )
    info = CaptureInfo(name="capture.hex", format=fmt, bytes=len(data), frames=len(frames))
    out = io.StringIO()
    stream_json(out, info, summary, lambda: analyse(data, content_format=fmt))
    return out.getvalue()


def test_P01_random_bytes_never_crash_and_every_byte_is_accounted_for():
    """P-01 malformed | Random bytes, 10,000 seeds -> no uncaught exception, every byte accounted for."""
    rng = random.Random(20261219)
    for seed in range(10_000):
        length = rng.randint(0, 64)
        data = bytes(rng.getrandbits(8) for _ in range(length))
        frames = list(analyse(data, content_format="auto"))
        if not data:
            assert len(frames) == 1 and frames[0].code == "E_EMPTY"
            continue
        assert frames, f"seed {seed}: no verdict produced"
        for frame in frames:
            assert frame.code
            assert frame.verdict in ("ok", "warning", "error")
        # RTU and TCP splitters account for every byte exactly once.
        ascii_frames = all(f.format == "ascii" for f in frames)
        if not ascii_frames:
            assert sum(f.length for f in frames) == len(data), f"seed {seed}: bytes lost"
            cursor = 0
            for frame in frames:
                assert frame.offset == cursor, f"seed {seed}: gap or overlap at offset {cursor}"
                cursor += frame.length


def test_P02_parse_then_reencode_is_byte_identical():
    """P-02 normal | Parse then re-encode every accepted frame -> byte-identical to input."""
    rtu = get_codec("rtu")
    ascii_codec = get_codec("ascii")
    tcp = get_codec("tcp")
    for raw in (REQ, RESP, EXC, O.rtu(247, 0x06, bytes.fromhex("00 0A 00 01"))):
        frame = rtu.parse(RawSlice(0, raw), 0)
        assert frame.verdict != "error"
        assert rtu.encode(frame) == raw
    a_frame = ascii_codec.parse(RawSlice(0, ASCII), 0)
    assert a_frame.code == "OK"
    assert ascii_codec.encode(a_frame) == ASCII
    t_frame = tcp.parse(RawSlice(0, TCP), 0)
    assert t_frame.code == "OK"
    assert tcp.encode(t_frame) == TCP


def test_P03_truncation_lattice_rejects_every_prefix():
    """P-03 malformed | Truncation at every offset of a valid frame -> every prefix rejected with a code."""
    for whole in (REQ, RESP):
        for cut in range(1, len(whole)):
            prefix = whole[:cut]
            frames = list(analyse(prefix, content_format="rtu"))
            assert frames, f"prefix of {cut} bytes produced no verdict"
            assert all(f.verdict == "error" for f in frames), f"prefix {cut} of {whole.hex()} was accepted"
            assert all(f.code.startswith("E_") for f in frames)


def test_P04_same_capture_parsed_twice_is_byte_identical():
    """P-04 normal | Same capture parsed twice -> identical reports, byte for byte."""
    mixed = REQ + RESP + O.rtu(1, 0x83, bytes([0x02])) + b"\x00\x00" + O.read_request(quantity=0)
    first = report_json(mixed, "rtu")
    second = report_json(mixed, "rtu")
    assert first == second
    parsed = json.loads(first)
    assert parsed["summary"]["errors"] >= 2


def test_P05_eight_parallel_runs_are_identical():
    """P-05 normal | Eight parallel runs on one capture -> identical output, no shared-state leak."""
    mixed = REQ + RESP + O.read_request(quantity=126) + REQ
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        outputs = list(pool.map(lambda _: report_json(mixed, "rtu"), range(8)))
    assert len(set(outputs)) == 1


def test_P06_one_hundred_thousand_mutated_frames_never_crash():
    """P-06 malformed | 100,000 mutated frames -> no uncaught exception, no silent acceptance."""
    rng = random.Random(1912)
    rtu = get_codec("rtu")
    bases = [
        REQ,
        RESP,
        EXC,
        O.rtu(1, 0x07, bytes(range(1, 13))),  # 16-byte frame
    ]
    # 50,000 single-bit flips: a CRC-valid frame must never survive any one-bit flip.
    for _ in range(50_000):
        base = bases[rng.randrange(len(bases))]
        bit = rng.randrange(len(base) * 8)
        mutated = bytearray(base)
        mutated[bit // 8] ^= 1 << (bit % 8)
        frame = rtu.parse(RawSlice(0, bytes(mutated), kind_hint=None), 0)
        assert frame.verdict == "error", f"bit {bit} flip of {base.hex()} accepted as {frame.code}"
        assert frame.code in ("E_CRC", "E_TRUNCATED_PDU")
    # 50,000 random frames of random length: always classified, never raises.
    ascii_codec = get_codec("ascii")
    for _ in range(50_000):
        length = rng.randint(0, 32)
        blob = bytes(rng.getrandbits(8) for _ in range(length))
        if length >= 4 and rng.random() < 0.25:
            text = b":" + blob.hex().encode("ascii") + (b"\r\n" if rng.random() < 0.7 else b"")
            frame = ascii_codec.parse(RawSlice(0, text), 0)
            assert frame.code
        else:
            frame = rtu.parse(RawSlice(0, blob), 0)
            assert frame.code
        assert frame.verdict in ("ok", "warning", "error")


def test_P07_streaming_peak_memory_is_bounded():
    """P-07 huge | Peak memory while streaming frames stays under the documented ceiling."""
    frame = REQ
    small = frame * 2_000
    large = frame * 10_000
    tracemalloc.start()
    n_small = sum(1 for _ in analyse(small, content_format="rtu"))
    _, peak_small = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    tracemalloc.start()
    n_large = sum(1 for _ in analyse(large, content_format="rtu"))
    _, peak_large = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert n_small == 2_000 and n_large == 10_000
    ceiling = 2 * 1024 * 1024  # 2 MB documented ceiling for the streaming iterator
    assert peak_small < ceiling
    assert peak_large < ceiling
    # Five times the frames must not mean five times the peak: memory is bounded, not proportional.
    assert peak_large < max(peak_small * 4, 256 * 1024)


def test_P08_suite_runs_with_networking_disabled():
    """P-08 normal | Whole suite with networking disabled -> passes offline."""
    with pytest.raises(RuntimeError, match="network access is disabled"):
        socket.socket()
    with pytest.raises(RuntimeError, match="network access is disabled"):
        socket.create_connection(("example.com", 80))
    cap = parse_capture_bytes(O.hex_text([REQ, RESP]).encode("utf-8"))
    frames = list(analyse(cap.data, content_format="rtu"))
    assert [f.code for f in frames] == ["OK", "OK"]
