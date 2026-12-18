"""Modbus ASCII codec (Modbus over Serial Line V1.02 §6.1).

Frame: ':' + hexadecimal pairs + CRLF.  The LRC is the two's complement of the
byte sum excluding the colon and the terminator.  Unlike RTU, ASCII frames are
delimited by text, so boundaries never need inference; this codec focuses on
hostile text (missing delimiters, stray characters, damaged LRC).
"""
from __future__ import annotations

from ..diagnostics import RULES
from ..integrity import lrc as compute_lrc
from ..model import Field, Finding, Frame
from .base import FrameCodec, RawSlice
from .pdu import parse_pdu, unit_findings

_HEX = b"0123456789abcdefABCDEF"


class AsciiCodec(FrameCodec):
    name = "ascii"

    def claims(self, data: bytes) -> bool:
        return data[:1] == b":" or _looks_ascii(data)

    def iter_slices(self, data: bytes):
        pos = 0
        n = len(data)
        while pos < n:
            idx = data.find(b"\r\n", pos)
            if idx == -1:
                rest = data[pos:]
                if rest:
                    yield RawSlice(pos, rest, meta={"unterminated": True})
                return
            line = data[pos:idx + 2]
            if line != b"\r\n":
                yield RawSlice(pos, line)
            pos = idx + 2

    def parse(self, sl: RawSlice, index: int, pending=None) -> Frame:
        raw = sl.data
        frame = Frame(index=index, offset=sl.offset, length=len(raw), format=self.name, raw=raw)

        def fail(code: str, message: str, start: int | None = None, end: int | None = None) -> Frame:
            frame.findings.append(
                Finding(
                    code=code,
                    message=message,
                    field="frame",
                    start=sl.offset if start is None else start,
                    end=sl.offset + len(raw) if end is None else end,
                    rule=RULES[code],
                )
            )
            return frame

        if sl.meta.get("unterminated"):
            if len(raw) == 1 and raw == b":":
                return fail("E_TRUNCATED_MIN", "ASCII frame holds only the start colon")
            return fail(
                "E_ASCII_FRAME",
                f"ASCII frame is missing the CRLF terminator ({len(raw)} byte(s) at end of stream)",
            )
        if not raw.startswith(b":"):
            return fail("E_ASCII_FRAME", "ASCII frame is missing the leading ':' start delimiter")
        if not raw.endswith(b"\r\n"):
            return fail("E_ASCII_FRAME", "ASCII frame is missing the CRLF terminator")

        content = raw[1:-2]
        if len(content) % 2 != 0:
            col = len(raw) - 1
            return fail(
                "E_ASCII_FRAME",
                f"ASCII frame has an odd number of hex digits ({len(content)}); invalid hex pair at column {col}",
                sl.offset + 1 + len(content) - 1,
                sl.offset + len(raw) - 2,
            )
        for i, ch in enumerate(content):
            if ch not in _HEX:
                col = i + 2  # 1-based column in the line (colon is column 1)
                shown = chr(ch) if 32 <= ch < 127 else f"0x{ch:02X}"
                return fail(
                    "E_ASCII_FRAME",
                    f"Invalid hex character {shown!r} at column {col} (byte offset {sl.offset + i + 1})",
                    sl.offset + 1 + i,
                    sl.offset + 2 + i,
                )
        try:
            decoded = bytes.fromhex(content.decode("ascii"))
        except ValueError:  # pragma: no cover - guarded by the per-character scan above
            return fail("E_ASCII_FRAME", "ASCII frame contains bytes that are not valid hex")

        if len(decoded) < 3:
            return fail(
                "E_TRUNCATED_MIN",
                f"ASCII frame decodes to {len(decoded)} byte(s) (address, function and LRC are required)",
            )

        unit = decoded[0]
        func = decoded[1]
        frame.unit = unit
        frame.function = func
        tx_lrc = decoded[-1]
        calc_lrc = compute_lrc(decoded[:-1])
        char_width = 2

        def ch_off(byte_index: int) -> int:
            return sl.offset + 1 + 2 * byte_index

        frame.fields.append(Field("unit", ch_off(0), 2, unit, f"0x{unit:02X} ({unit})"))
        if calc_lrc != tx_lrc:
            frame.fields.append(
                Field("function", ch_off(1), 2, func, f"0x{func:02X}")
            )
            frame.fields.append(
                Field(
                    "lrc",
                    ch_off(len(decoded) - 1),
                    2,
                    f"0x{tx_lrc:02X}",
                    f"computed 0x{calc_lrc:02X}, frame 0x{tx_lrc:02X}",
                )
            )
            frame.findings.append(
                Finding(
                    code="E_LRC",
                    message=f"LRC mismatch: computed 0x{calc_lrc:02X}, frame carries 0x{tx_lrc:02X}",
                    field="lrc",
                    start=ch_off(len(decoded) - 1),
                    end=ch_off(len(decoded) - 1) + 2,
                    rule=RULES["E_LRC"],
                    computed_lrc=calc_lrc,
                    expected_lrc=tx_lrc,
                )
            )
            frame.payload = decoded[2:-1]
            frame.kind = "unparsed"
            return frame

        frame.fields.append(
            Field("lrc", ch_off(len(decoded) - 1), 2, f"0x{tx_lrc:02X}", f"0x{tx_lrc:02X} ok")
        )
        frame.payload = decoded[2:-1]

        res = parse_pdu(
            func,
            decoded[2:-1],
            func_start=ch_off(1),
            func_width=char_width,
            body_start=ch_off(2),
            body_step=char_width,
            kind_hint=sl.kind_hint,
            expected_response=(
                pending is not None and pending.unit == unit and pending.function == func
            ),
        )
        frame.fields = [frame.fields[0]] + res.fields + [frame.fields[-1]]
        frame.findings.extend(res.findings)
        frame.kind = res.kind
        frame.address = res.address
        frame.quantity = res.quantity
        frame.byte_count = res.byte_count
        frame.values = res.values
        unit_findings(frame, unit, ch_off(0), 2, tcp=False)
        return frame

    def encode(self, frame: Frame) -> bytes:
        unit = frame.unit if frame.unit is not None else 0
        func = frame.function if frame.function is not None else 0
        body = bytes([unit, func]) + frame.payload
        body = body + bytes([compute_lrc(body)])
        return b":" + body.hex().upper().encode("ascii") + b"\r\n"


def _looks_ascii(data: bytes) -> bool:
    """True for a printable ASCII payload that reads as ASCII frame text."""
    if not data:
        return False
    sample = data[:256]
    for b in sample:
        if b in (9, 10, 13):
            continue
        if b < 32 or b > 126:
            return False
    stripped = data.strip()
    if stripped.startswith(b":"):
        return True
    core = data.replace(b"\r", b"").replace(b"\n", b"").replace(b" ", b"")
    return bool(core) and all(c in _HEX for c in core) and (b"\r" in data or b"\n" in data)
