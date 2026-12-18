"""Modbus RTU codec.

An RTU stream has no explicit frame delimiter: on a serial line the boundary is
the 3.5-character silent interval, which a byte capture without timestamps does
not contain.  The splitter therefore recovers boundaries from the protocol
itself — the fixed shape of each function and the CRC-16 that must validate —
and uses the same CRC to resynchronise after damaged bytes.

Length model (Modbus Application Protocol V1.1b3 §6):
  01-04 request  8 bytes total   response 5 + byte_count bytes total
  05-06          8 bytes total   (request and response have the same shape)
  0F/10 request  9 + byte_count  response 8 bytes
  exception      5 bytes         (more than 5 is an exception-payload defect)
  other          recovered from the smallest length whose CRC validates
"""
from __future__ import annotations

from ..diagnostics import RULES
from ..integrity import crc16, crc16_of, crc16_step, crc_bytes, crc_hypotheses, transmitted_crc
from ..model import Field, Finding, Frame
from .base import FrameCodec, RawSlice
from .pdu import READ_FUNCTIONS, parse_pdu, unit_findings

MIN_RTU = 4
MAX_RTU = 256


class RtuCodec(FrameCodec):
    name = "rtu"

    def claims(self, data: bytes) -> bool:
        if len(data) < MIN_RTU:
            return False
        first = next(self.iter_slices(data), None)
        if first is None or first.boundary is not None:
            return False
        frame = self.parse(first, 0)
        return frame.verdict != "error" or frame.code == "E_CRC"

    # ------------------------------------------------------------------
    # Byte helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _crc_ok(data: bytes, pos: int, length: int) -> bool:
        if length < MIN_RTU or length > MAX_RTU:
            return False
        tx = data[pos + length - 2] | (data[pos + length - 1] << 8)
        return crc16_of(data, pos, pos + length - 2) == tx

    @staticmethod
    def _find_crc_boundary(data: bytes, pos: int, limit: int) -> int | None:
        """Smallest n in [4, limit] whose trailing two bytes validate as a CRC."""
        remaining = len(data) - pos
        hi = min(limit, MAX_RTU, remaining)
        if hi < MIN_RTU:
            return None
        crc = crc16_step(0xFFFF, data[pos])
        for n in range(MIN_RTU, hi + 1):
            crc = crc16_step(crc, data[pos + n - 3])
            tx = data[pos + n - 2] | (data[pos + n - 1] << 8)
            if crc == tx:
                return n
        return None

    @staticmethod
    def _matches(pending, unit: int, func: int) -> bool:
        return pending is not None and pending.unit == unit and pending.function == func

    # ------------------------------------------------------------------
    # Boundary inspection
    # ------------------------------------------------------------------
    def _inspect(self, data: bytes, pos: int, pending):
        """Classify the bytes at ``pos``.

        Returns (category, length, kind_hint) where category is one of
        "valid" (CRC validates), "defined" (the shape fixes a length that is
        present, but its CRC does not validate), "truncated" (declared length
        runs past the end of the stream) or "unknown".
        """
        rem = len(data) - pos
        func = data[pos + 1]

        if func & 0x80:
            base = func & 0x7F
            if base == 0:
                return self._generic(data, pos, rem)
            if rem >= 5 and self._crc_ok(data, pos, 5):
                return ("valid", 5, "exception")
            if rem > 5:
                b = self._find_crc_boundary(data, pos, MAX_RTU)
                if b is not None and b >= 5:
                    return ("valid", b, "exception")
            if rem >= 5:
                # An exception frame whose CRC does not validate has no other
                # shape evidence than its function byte; leave it to the
                # generic recovery so that junk before a valid frame is
                # reported as E_SYNC_LOSS, not as a corrupt exception.
                return ("unknown", 0, None)
            return ("truncated", 5, "exception")

        if func in READ_FUNCTIONS:
            req_valid = rem >= 8 and self._crc_ok(data, pos, 8)
            bc = data[pos + 2]
            resp_len = 5 + bc
            resp_range = 1 <= bc <= 250
            resp_valid = resp_range and rem >= resp_len and self._crc_ok(data, pos, resp_len)
            matches = self._matches(pending, data[pos], func)
            if matches:
                if resp_valid:
                    return ("valid", resp_len, "response")
                if req_valid:
                    return ("valid", 8, "request")
                if resp_range and rem < resp_len:
                    return ("truncated", resp_len, "response")
                if resp_range and rem >= resp_len:
                    return ("defined", resp_len, "response")
                if rem >= 8:
                    return ("defined", 8, "request")
                return ("truncated", 8, "request")
            if req_valid:
                return ("valid", 8, "request")
            if resp_valid:
                return ("valid", resp_len, "response")
            if resp_range and rem == resp_len and resp_len != 8:
                # The whole remaining chunk is shaped like a response whose CRC
                # is damaged (e.g. byte-swapped CRC bytes).
                return ("defined", resp_len, "response")
            if rem >= 8:
                return ("defined", 8, "request")
            if resp_range and rem < resp_len:
                return ("truncated", resp_len, "response")
            return ("truncated", 8, "request")

        if func in (5, 6):
            kind = "response" if self._matches(pending, data[pos], func) else "request"
            if rem >= 8 and self._crc_ok(data, pos, 8):
                return ("valid", 8, kind)
            if rem < 8:
                return ("truncated", 8, kind)
            return ("defined", 8, kind)

        if func in (15, 16):
            bc = data[pos + 6] if rem >= 7 else None
            bc_ok = bc is not None and 0 <= bc <= 250
            req_len = 9 + bc if bc_ok else None
            resp_valid = rem >= 8 and self._crc_ok(data, pos, 8)
            req_valid = req_len is not None and req_len <= MAX_RTU and rem >= req_len and self._crc_ok(data, pos, req_len)
            matches = self._matches(pending, data[pos], func)
            if matches:
                if resp_valid:
                    return ("valid", 8, "response")
                if req_valid:
                    return ("valid", req_len, "request")
                if req_len is not None and req_len <= MAX_RTU and rem >= 9 and rem < req_len:
                    return ("truncated", req_len, "request")
                if rem >= 8:
                    return ("defined", 8, "response")
                return ("truncated", 8, "response")
            if req_valid:
                return ("valid", req_len, "request")
            if resp_valid:
                return ("valid", 8, "response")
            if req_len is not None and req_len <= MAX_RTU and rem >= 9 and rem < req_len:
                return ("truncated", req_len, "request")
            if req_len is not None and req_len <= MAX_RTU and rem >= req_len:
                return ("defined", req_len, "request")
            if rem >= 8:
                return ("defined", 8, "response")
            return ("truncated", 8, "response")

        return self._generic(data, pos, rem)

    def _generic(self, data: bytes, pos: int, rem: int):
        b = self._find_crc_boundary(data, pos, MAX_RTU)
        if b is not None:
            return ("valid", b, "request")
        return ("unknown", 0, None)

    def _valid_start(self, data: bytes, pos: int) -> bool:
        """True when a clean (error-free) frame starts at ``pos``."""
        if len(data) - pos < MIN_RTU:
            return False
        cat, length, kind = self._inspect(data, pos, None)
        if cat != "valid":
            return False
        frame = self.parse(RawSlice(pos, data[pos:pos + length], kind_hint=kind), 0)
        return frame.verdict != "error"

    def iter_slices(self, data: bytes):
        n = len(data)
        pos = 0
        pending = None  # lightweight (unit, function) of the last request
        while pos < n:
            rem = n - pos
            if rem < MIN_RTU:
                code = "E_TRUNCATED_MIN" if pos == 0 else "E_TRAILING_BYTES"
                if code == "E_TRUNCATED_MIN":
                    msg = f"{rem} byte(s) is shorter than the 4-byte minimum RTU ADU"
                else:
                    msg = f"{rem} trailing byte(s) after a complete frame do not start a valid frame"
                yield RawSlice(pos, data[pos:], boundary=code, message=msg)
                return

            cat, length, kind = self._inspect(data, pos, pending)
            if cat == "valid":
                raw = data[pos:pos + length]
                yield RawSlice(pos, raw, kind_hint=kind)
                if kind == "request":
                    pending = _Pending(raw[0], raw[1])
                elif kind in ("response", "exception"):
                    pending = None
                pos += length
                continue

            if cat == "truncated":
                yield RawSlice(
                    pos,
                    data[pos:],
                    kind_hint=kind,
                    boundary="E_TRUNCATED_PDU",
                    message=(
                        f"Frame ends inside its declared length: {rem} byte(s) present, "
                        f"{length} declared"
                    ),
                )
                return

            # "defined" (shape known, CRC invalid) or "unknown": before blaming
            # these bytes, check whether a valid frame starts inside them.
            if cat == "defined":
                scan = min(length - 1, rem - MIN_RTU)
            else:
                scan = min(255, rem - MIN_RTU)
            found = None
            for rel in range(1, scan + 1):
                if self._valid_start(data, pos + rel):
                    found = pos + rel
                    break
            if found is not None:
                yield RawSlice(
                    pos,
                    data[pos:found],
                    boundary="E_SYNC_LOSS",
                    message=(
                        f"{found - pos} byte(s) at offset {pos} are not accounted for by any framing rule; "
                        f"frame recovered at offset {found}"
                    ),
                )
                pending = None
                pos = found
                continue

            if cat == "defined":
                yield RawSlice(pos, data[pos:pos + length], kind_hint=kind)
                pos += length
            else:
                take = min(rem, 8)
                yield RawSlice(pos, data[pos:pos + take])
                pos += take
            pending = None

    # ------------------------------------------------------------------
    # Parsing
    # ------------------------------------------------------------------
    def parse(self, sl: RawSlice, index: int, pending=None) -> Frame:
        raw = sl.data
        frame = Frame(index=index, offset=sl.offset, length=len(raw), format=self.name, raw=raw)

        # Splitter-decided boundary problems.
        if sl.boundary is not None and sl.boundary != "E_TRUNCATED_PDU":
            if sl.boundary == "E_SYNC_LOSS":
                f = Finding(
                    code="E_SYNC_LOSS",
                    message=sl.message or "Bytes not accounted for by any framing rule",
                    field="data",
                    start=sl.offset,
                    end=sl.offset + len(raw),
                    rule=RULES["E_SYNC_LOSS"],
                )
                frame.findings.append(f)
            else:
                f = Finding(
                    code=sl.boundary,
                    message=sl.message or sl.boundary,
                    field="frame",
                    start=sl.offset,
                    end=sl.offset + len(raw),
                    rule=RULES.get(sl.boundary, ""),
                )
                frame.findings.append(f)
            return frame

        if sl.boundary == "E_TRUNCATED_PDU":
            # The header bytes we do have still name a unit and a function.
            if len(raw) >= 2:
                frame.unit = raw[0]
                frame.function = raw[1]
                frame.fields.append(
                    Field("unit", sl.offset, 1, raw[0], f"0x{raw[0]:02X} ({raw[0]})")
                )
                frame.fields.append(
                    Field("function", sl.offset + 1, 1, raw[1], f"0x{raw[1]:02X}")
                )
            frame.findings.append(
                Finding(
                    code="E_TRUNCATED_PDU",
                    message=sl.message or "Frame ends before the length its own fields declare",
                    field="frame",
                    start=sl.offset,
                    end=sl.offset + len(raw),
                    rule=RULES["E_TRUNCATED_PDU"],
                )
            )
            return frame

        if len(raw) < MIN_RTU:
            frame.findings.append(
                Finding(
                    code="E_TRUNCATED_MIN",
                    message=f"{len(raw)} byte(s) is shorter than the 4-byte minimum RTU ADU",
                    field="frame",
                    start=sl.offset,
                    end=sl.offset + len(raw),
                    rule=RULES["E_TRUNCATED_MIN"],
                )
            )
            return frame

        unit = raw[0]
        func = raw[1]
        frame.unit = unit
        frame.function = func

        tx_crc = transmitted_crc(raw)
        calc_crc = crc16(raw[:-2])
        if calc_crc != tx_crc:
            finding = Finding(
                code="E_CRC",
                message=(
                    f"CRC mismatch: computed 0x{calc_crc:04X}, frame carries 0x{tx_crc:04X} (low byte first)"
                ),
                field="crc",
                start=sl.offset + len(raw) - 2,
                end=sl.offset + len(raw),
                rule=RULES["E_CRC"],
                computed_crc=calc_crc,
                expected_crc=tx_crc,
            )
            for hint in crc_hypotheses(raw, tx_crc):
                finding.add_hint(hint)
            frame.findings.append(finding)
            frame.fields.append(Field("unit", sl.offset, 1, unit, f"0x{unit:02X} ({unit})"))
            frame.fields.append(
                Field("function", sl.offset + 1, 1, func, f"0x{func:02X}")
            )
            frame.fields.append(
                Field("crc", sl.offset + len(raw) - 2, 2, f"0x{tx_crc:04X}",
                      f"computed 0x{calc_crc:04X}, frame 0x{tx_crc:04X}")
            )
            frame.payload = raw[2:-2]
            frame.kind = "unparsed"
            return frame

        frame.fields.append(Field("unit", sl.offset, 1, unit, f"0x{unit:02X} ({unit})"))
        frame.fields.append(
            Field(
                "crc",
                sl.offset + len(raw) - 2,
                2,
                f"0x{tx_crc:04X}",
                f"0x{tx_crc:04X} ok",
            )
        )
        frame.payload = raw[2:-2]

        kind_hint = sl.kind_hint
        expected_response = self._matches(pending, unit, func)

        res = parse_pdu(
            func,
            raw[2:-2],
            func_start=sl.offset + 1,
            func_width=1,
            body_start=sl.offset + 2,
            body_step=1,
            kind_hint=kind_hint,
            expected_response=expected_response,
        )
        # unit field first, then the PDU fields (function is re-added by parse_pdu).
        frame.fields = [frame.fields[0]] + res.fields + [frame.fields[1]]
        frame.findings.extend(res.findings)
        frame.kind = res.kind
        frame.address = res.address
        frame.quantity = res.quantity
        frame.byte_count = res.byte_count
        frame.values = res.values
        self._address_findings(frame, unit, sl.offset)
        return frame

    @staticmethod
    def _address_findings(frame: Frame, unit: int, offset: int) -> None:
        unit_findings(frame, unit, offset, 1, tcp=False)

    def encode(self, frame: Frame) -> bytes:
        unit = frame.unit if frame.unit is not None else 0
        func = frame.function if frame.function is not None else 0
        body = bytes([unit, func]) + frame.payload
        crc = crc16(body)
        return body + crc_bytes(crc)


class _Pending:
    __slots__ = ("unit", "function")

    def __init__(self, unit: int, function: int):
        self.unit = unit
        self.function = function
