"""Built-in golden-vector checks that run without pytest.

``python -m framewright selftest`` re-derives the published specification
vectors below and parses each frame, comparing the verdict with the value
written out by hand at planning time (DESIGN_SPEC §6.1).
"""
from __future__ import annotations

from .codec import get_codec
from .codec.base import RawSlice
from .integrity import crc_bytes, crc16, lrc

# Vectors 1-4, 6-8 are copied from DESIGN_SPEC §6.1 (computed during planning).
# Vector 5 is the read-coils pair described in the same table.
VECTORS = [
    ("V1 read 2 holding registers", "rtu", "01 03 00 00 00 02 C4 0B", "OK", "request"),
    ("V2 read 1 holding register", "rtu", "01 03 00 00 00 01 84 0A", "OK", "request"),
    ("V3 specification worked example", "rtu", "11 03 00 6B 00 03 76 87", "OK", "request"),
    ("V4 response 2 registers", "rtu", "01 03 04 00 0A 00 0B 9B F6", "OK", "response"),
    ("V5a read 10 coils request", "rtu", "01 01 00 00 00 0A BC 0D", "OK", "request"),
    ("V5b read 10 coils response", "rtu", "01 01 02 FF 03 B8 0D", "OK", "response"),
    ("V6 ASCII frame for 11 03 00 6B 00 03", "ascii",
     "3A 31 31 30 33 30 30 36 42 30 30 30 33 37 45 0D 0A", "OK", "request"),
    ("V7 exception 02 for function 03", "rtu", "01 83 02 C0 F1", "OK", "exception"),
    ("V8 quantity zero", "rtu", "01 03 00 00 00 00 45 CA", "E_QUANTITY_ZERO", "request"),
]


def _checks():
    # CRC-16/MODBUS check value for "123456789" is 0x4B37.
    yield ("CRC-16/MODBUS check value 0x4B37", crc16(b"123456789") == 0x4B37,
           f"computed 0x{crc16(b'123456789'):04X}")
    # LRC of the V6 frame body is 0x7E (DESIGN_SPEC §6.1).
    yield ("LRC of 11 03 00 6B 00 03 is 0x7E", lrc(bytes.fromhex("11 03 00 6B 00 03")) == 0x7E,
           f"computed 0x{lrc(bytes.fromhex('11 03 00 6B 00 03')):02X}")
    for name, fmt, hex_text, expect_code, expect_kind in VECTORS:
        raw = bytes.fromhex(hex_text.replace(" ", ""))
        codec = get_codec(fmt)
        frame = codec.parse(RawSlice(0, raw), 0)
        ok = frame.code == expect_code and frame.kind == expect_kind
        if ok:
            ok = codec.encode(frame) == raw
        detail = f"code={frame.code} kind={frame.kind}"
        yield (name, ok, detail)


def run_selftest(out=None) -> int:
    failures = 0
    for name, ok, detail in _checks():
        status = "PASS" if ok else "FAIL"
        if not ok:
            failures += 1
        line = f"[{status}] {name}: {detail}"
        if out is not None:
            out.write(line + "\n")
        else:
            print(line)
    summary = f"{len(VECTORS) + 2 - failures}/{len(VECTORS) + 2} checks passed"
    if out is not None:
        out.write(summary + "\n")
    else:
        print(summary)
    return 0 if failures == 0 else 1
