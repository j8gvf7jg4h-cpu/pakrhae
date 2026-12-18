"""Every diagnostic code in the table has a case that fires it and a clean capture where it stays silent.

This is the machine-checked version of the README claim "every rule in the
diagnostics table has at least one test that shows it firing and one that
shows it not firing" (DESIGN_SPEC §8.4).
"""
from __future__ import annotations

import pytest

from framewright.capture import CaptureError, parse_capture_bytes, read_capture
from framewright.decode import MapInvalidError, load_map_obj
from framewright.diagnostics import RULES
from framewright.diagnostics.engine import analyse
from framewright.model import CODE_SEVERITY
from tests import oracle as O

REQ = O.H(O.PUBLISHED["read2"])
RESP = O.H(O.PUBLISHED["response2"])


def frame_codes(data: bytes, fmt="rtu", **kw) -> set[str]:
    return {f.code for f in analyse(data, content_format=fmt, **kw)}


def map_codes(registers, data, fmt="rtu"):
    regmap = load_map_obj(O.map_obj(registers))
    return {f.code for f in analyse(data, content_format=fmt, regmap=regmap)}


def pair(data: bytes) -> bytes:
    return O.read_request(quantity=2) + O.read_response(data=data)


def _t03_frame() -> bytes:
    return (
        (1).to_bytes(2, "big") + b"\x00\x00" + (6).to_bytes(2, "big") + bytes([1])
        + bytes.fromhex("03 04 00 0A 00 0B FF")
    )


def _ascii_bad_lrc() -> bytes:
    good = bytearray(O.ascii_frame(0x11, 0x03, bytes.fromhex("00 6B 00 03")))
    good[good.index(b"6")] = ord("7")
    return bytes(good)


def _timing_capture() -> tuple[bytes, dict]:
    char = 11.0 / 9600 * 1000.0
    text = O.jsonl_text([
        {"bytes_hex": REQ.hex(), "ts": 0.0},
        {"bytes_hex": REQ.hex(), "ts": 8 * char + 4.0},
    ])
    cap = parse_capture_bytes(text.encode("utf-8"))
    return cap.data, cap.timestamps


def _backwards_capture() -> tuple[bytes, dict]:
    text = O.jsonl_text([
        {"bytes_hex": REQ.hex(), "ts": 100.0},
        {"bytes_hex": REQ.hex(), "ts": 50.0},
    ])
    cap = parse_capture_bytes(text.encode("utf-8"))
    return cap.data, cap.timestamps


# Map: code -> thunk returning the set of codes seen for that scenario.
SAMPLES = {
    "E_EMPTY": lambda: frame_codes(b"", "rtu"),
    "E_TRUNCATED_MIN": lambda: frame_codes(b"\x01", "rtu"),
    "E_TRUNCATED_PDU": lambda: frame_codes(REQ[:-1], "rtu"),
    "E_TRAILING_BYTES": lambda: frame_codes(REQ + b"\x99", "rtu"),
    "E_SYNC_LOSS": lambda: frame_codes(b"\xde\xad\xbe\xef\x00" + REQ, "rtu"),
    "E_CRC": lambda: frame_codes(bytes.fromhex("01 03 00 00 00 02 C4 0A"), "rtu"),
    "E_LRC": lambda: frame_codes(_ascii_bad_lrc(), "ascii"),
    "E_ASCII_FRAME": lambda: frame_codes(b"1103006B00037E\r\n", "ascii"),
    "E_UNIT_RANGE": lambda: frame_codes(O.read_request(unit=248), "rtu"),
    "E_UNIT_BROADCAST_RESPONSE": lambda: frame_codes(O.rtu(0, 3, bytes.fromhex("04 00 0A 00 0B")), "rtu"),
    "E_UNIT_MISMATCH": lambda: frame_codes(REQ + O.read_response(unit=2, data=bytes.fromhex("00 0A 00 0B")), "rtu"),
    "E_FUNC_RESERVED": lambda: frame_codes(O.rtu(1, 0, b"\x00\x00"), "rtu"),
    "E_FUNC_UNKNOWN": lambda: frame_codes(O.rtu(1, 0x41, b"\x00\x00\x00\x01"), "rtu"),
    "E_FUNC_UNSUPPORTED": lambda: frame_codes(O.rtu(1, 0x07, b""), "rtu"),
    "E_QUANTITY_ZERO": lambda: frame_codes(O.H(O.PUBLISHED["quantity_zero"]), "rtu"),
    "E_QUANTITY_OVER_LIMIT": lambda: frame_codes(O.read_request(quantity=126), "rtu"),
    "E_BYTE_COUNT_MISMATCH": lambda: frame_codes(REQ + O.rtu(1, 3, bytes.fromhex("03 00 0A 00")), "rtu"),
    "E_EXCEPTION_PAYLOAD": lambda: frame_codes(O.rtu(1, 0x83, b"\x02\x00"), "rtu"),
    "E_EXCEPTION_CODE_UNKNOWN": lambda: frame_codes(O.rtu(1, 0x83, b"\x09"), "rtu"),
    "E_PROTOCOL_ID": lambda: frame_codes(O.tcp(1, 1, 3, bytes.fromhex("00 00 00 02"), protocol=1), "tcp"),
    "E_LENGTH_DECLARED_MISMATCH": lambda: frame_codes(_t03_frame(), "tcp"),
    "E_LENGTH_OVER_LIMIT": lambda: frame_codes(O.tcp(1, 1, 3, bytes.fromhex("00 00 00 02"), length=300), "tcp"),
    "E_VALUE_NOT_FINITE": lambda: map_codes(
        [{"address": 40001, "type": "float32", "scale": 1}],
        O.read_request(quantity=2) + O.read_response(data=bytes.fromhex("7F C0 00 00")),
    ),
    "E_VALUE_RANGE": lambda: map_codes(
        [{"address": 40001, "type": "uint16", "scale": 0.1, "max": 10}],
        O.read_request(quantity=1) + O.read_response(data=bytes.fromhex("00 C8")),
    ),
    "E_MAP_UNKNOWN_REF": lambda: map_codes(
        [{"address": 40001, "type": "uint16", "scale": 1}],
        O.read_request(address=9, quantity=1) + O.read_response(data=bytes.fromhex("00 0A")),
    ),
    "W_TIMING_GAP": lambda: frame_codes(_timing_capture()[0], "rtu", timestamps=_timing_capture()[1], baud=9600),
    "W_TIMESTAMP_ORDER": lambda: frame_codes(_backwards_capture()[0], "rtu", timestamps=_backwards_capture()[1], baud=9600),
    "W_UNIT_BROADCAST": lambda: frame_codes(O.rtu(0, 0x06, bytes.fromhex("00 0A 00 01")), "rtu"),
    "W_UNIT_ZERO_TCP": lambda: frame_codes(O.tcp(1, 0, 3, bytes.fromhex("00 00 00 02")), "tcp"),
    "W_TXN_REUSED": lambda: frame_codes(
        O.tcp(7, 1, 3, bytes.fromhex("00 00 00 02")) + O.tcp(7, 1, 3, bytes.fromhex("00 01 00 02")), "tcp"
    ),
    "W_SUBNORMAL": lambda: map_codes(
        [{"address": 40001, "type": "float32", "word_order": "ABCD", "scale": 1}],
        O.read_request(quantity=2) + O.read_response(data=bytes.fromhex("00 00 00 01")),
    ),
}


def _exception_code(code: str):
    if code == "E_MAP_INVALID":
        with pytest.raises(MapInvalidError) as exc:
            load_map_obj(O.map_obj([{"address": 40001, "type": "uint16"}, {"address": 40001, "type": "uint16"}]))
        return {exc.value.code}
    if code == "E_INPUT_ENCODING":
        with pytest.raises(CaptureError) as exc:
            parse_capture_bytes(b"\xef\xbb\xbf01 03 00 00 00 02 C4 0B\n")
        return {exc.value.code}
    if code == "E_IO":
        with pytest.raises(CaptureError) as exc:
            read_capture("/nonexistent/path/for/framewright.hex")
        return {exc.value.code}
    raise AssertionError(code)


ALL_CODES = sorted(CODE_SEVERITY)
assert set(ALL_CODES) == set(RULES), "every severity code must carry a rule citation"


@pytest.mark.parametrize("code", ALL_CODES)
def test_every_code_fires(code):
    if code in SAMPLES:
        produced = SAMPLES[code]()
    else:
        produced = _exception_code(code)
    assert code in produced, f"{code} did not fire; saw {sorted(produced)}"


def test_clean_capture_fires_no_diagnostic_code():
    frames = list(analyse(REQ + RESP, content_format="rtu"))
    assert [f.code for f in frames] == ["OK", "OK"]
    assert [f.verdict for f in frames] == ["ok", "ok"]
    for f in frames:
        assert f.findings == []
