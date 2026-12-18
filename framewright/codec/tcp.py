"""Modbus TCP codec: MBAP header plus PDU (Modbus Messaging on TCP/IP V1.0b).

MBAP header (7 bytes):
  transaction id (2) | protocol id (2, must be 0) | length (2, unit + PDU) | unit (1)
The length field is the frame's own declaration of its size and is trusted to
find the next frame; a disagreement with the bytes present is a finding, not a
silent resynchronisation.
"""
from __future__ import annotations

from ..diagnostics import RULES
from ..integrity import looks_like_rtu
from ..model import Field, Finding, Frame
from .base import FrameCodec, RawSlice
from .pdu import parse_pdu, unit_findings

MAX_MBAP_LENGTH = 254  # unit id (1) + PDU maximum (253)


class TcpCodec(FrameCodec):
    name = "tcp"

    def claims(self, data: bytes) -> bool:
        if len(data) < 8:
            return False
        if data[2:4] != b"\x00\x00":
            return False
        declared = (data[4] << 8) | data[5]
        return 2 <= declared <= MAX_MBAP_LENGTH

    def iter_slices(self, data: bytes):
        n = len(data)
        pos = 0
        while pos < n:
            rem = n - pos
            if rem < 4:
                code = "E_TRUNCATED_MIN" if pos == 0 else "E_TRAILING_BYTES"
                yield RawSlice(pos, data[pos:], boundary=code,
                               message=f"{rem} byte(s) is shorter than the 4-byte MBAP minimum")
                return
            if rem < 7:
                yield RawSlice(pos, data[pos:], boundary="E_TRUNCATED_PDU",
                               message=f"MBAP header truncated: {rem} of 7 bytes present")
                return
            declared = (data[pos + 4] << 8) | data[pos + 5]
            total = 6 + declared
            if declared > MAX_MBAP_LENGTH:
                # A length field that lies beyond the protocol ceiling cannot be
                # trusted as a boundary; blame the bytes we have and stop.
                yield RawSlice(
                    pos,
                    data[pos:],
                    meta={"over_limit": True, "declared": declared},
                )
                return
            if declared < 2:
                # 0 or 1: no room for a function code.
                take = min(rem, max(total, 7))
                yield RawSlice(pos, data[pos:pos + take], meta={"declared": declared, "short_header": True})
                pos += take
                continue
            if rem < total:
                yield RawSlice(
                    pos,
                    data[pos:],
                    meta={"declared": declared, "truncated": True},
                )
                return
            extra = rem - total
            meta = {"declared": declared}
            if 0 < extra < 7:
                # Bytes after the frame cannot start another MBAP header: the
                # length field disagreed with what the capture actually holds.
                meta["mismatch_extra"] = extra
                yield RawSlice(pos, data[pos:pos + total], meta=meta)
                return
            yield RawSlice(pos, data[pos:pos + total], meta=meta)
            pos += total

    def parse(self, sl: RawSlice, index: int, pending=None) -> Frame:
        raw = sl.data
        frame = Frame(index=index, offset=sl.offset, length=len(raw), format=self.name, raw=raw)

        if sl.boundary is not None:
            code = sl.boundary
            frame.findings.append(
                Finding(
                    code=code,
                    message=sl.message or code,
                    field="frame",
                    start=sl.offset,
                    end=sl.offset + len(raw),
                    rule=RULES.get(code, ""),
                )
            )
            if len(raw) >= 4:
                frame.transaction = (raw[0] << 8) | raw[1]
            return frame

        if len(raw) < 7:
            frame.findings.append(
                Finding(
                    code="E_TRUNCATED_PDU",
                    message=f"MBAP header truncated: {len(raw)} of 7 bytes present",
                    field="frame",
                    start=sl.offset,
                    end=sl.offset + len(raw),
                    rule=RULES["E_TRUNCATED_PDU"],
                )
            )
            return frame

        txn = (raw[0] << 8) | raw[1]
        proto = (raw[2] << 8) | raw[3]
        declared = (raw[4] << 8) | raw[5]
        unit = raw[6]
        frame.transaction = txn
        frame.unit = unit

        frame.fields.append(Field("transaction", sl.offset, 2, txn, f"0x{txn:04X}"))
        frame.fields.append(Field("protocol", sl.offset + 2, 2, proto, f"0x{proto:04X}"))
        frame.fields.append(Field("length", sl.offset + 4, 2, declared, f"0x{declared:04X} ({declared})"))
        frame.fields.append(Field("unit", sl.offset + 6, 1, unit, f"0x{unit:02X} ({unit})"))

        header_error = False

        if proto != 0:
            finding = Finding(
                code="E_PROTOCOL_ID",
                message=f"MBAP protocol identifier is 0x{proto:04X}; only 0 identifies Modbus",
                field="protocol",
                start=sl.offset + 2,
                end=sl.offset + 4,
                rule=RULES["E_PROTOCOL_ID"],
            )
            # A common cause: an RTU frame read by the TCP codec.  Only hinted
            # when the bytes actually validate as RTU (CRC over all of them).
            if looks_like_rtu(raw):
                finding.add_hint("looks_like_rtu")
            frame.findings.append(finding)
            header_error = True

        over_limit = declared > MAX_MBAP_LENGTH
        if over_limit:
            frame.findings.append(
                Finding(
                    code="E_LENGTH_OVER_LIMIT",
                    message=(
                        f"MBAP length {declared} exceeds the {MAX_MBAP_LENGTH}-byte ceiling "
                        f"(unit id + 253-byte PDU)"
                    ),
                    field="length",
                    start=sl.offset + 4,
                    end=sl.offset + 6,
                    rule=RULES["E_LENGTH_OVER_LIMIT"],
                )
            )
            header_error = True

        if not over_limit and declared < 2:
            frame.findings.append(
                Finding(
                    code="E_TRUNCATED_PDU",
                    message=(
                        f"MBAP length {declared} leaves no function code in the PDU"
                        if declared == 1
                        else f"MBAP length {declared} is shorter than the unit identifier"
                    ),
                    field="length",
                    start=sl.offset + 4,
                    end=sl.offset + 6,
                    rule=RULES["E_TRUNCATED_PDU"],
                )
            )
            header_error = True

        if not over_limit and declared >= 2 and len(raw) < 6 + declared:
            frame.findings.append(
                Finding(
                    code="E_TRUNCATED_PDU",
                    message=(
                        f"MBAP length declares {declared} bytes after the 6-byte prefix "
                        f"but only {len(raw) - 6} are present"
                    ),
                    field="length",
                    start=sl.offset + 4,
                    end=sl.offset + 6,
                    rule=RULES["E_TRUNCATED_PDU"],
                )
            )
            header_error = True

        extra = sl.meta.get("mismatch_extra")
        if extra:
            frame.findings.append(
                Finding(
                    code="E_LENGTH_DECLARED_MISMATCH",
                    message=(
                        f"MBAP length field declares {declared} bytes after the prefix, "
                        f"but {extra} more byte(s) follow the frame"
                    ),
                    field="length",
                    start=sl.offset + 4,
                    end=sl.offset + 6,
                    rule=RULES["E_LENGTH_DECLARED_MISMATCH"],
                )
            )
            header_error = True

        if header_error:
            frame.kind = "unparsed"
            return frame

        func = raw[7]
        frame.function = func
        frame.payload = raw[8:6 + declared]

        res = parse_pdu(
            func,
            raw[8:6 + declared],
            func_start=sl.offset + 7,
            func_width=1,
            body_start=sl.offset + 8,
            body_step=1,
            kind_hint=sl.kind_hint,
            expected_response=(
                pending is not None and pending.unit == unit and pending.function == func
            ),
        )
        frame.fields = frame.fields + res.fields
        frame.findings.extend(res.findings)
        frame.kind = res.kind
        frame.address = res.address
        frame.quantity = res.quantity
        frame.byte_count = res.byte_count
        frame.values = res.values
        unit_findings(frame, unit, sl.offset + 6, 1, tcp=True)
        return frame

    def encode(self, frame: Frame) -> bytes:
        txn = frame.transaction if frame.transaction is not None else 0
        unit = frame.unit if frame.unit is not None else 0
        func = frame.function if frame.function is not None else 0
        pdu = bytes([func]) + frame.payload
        length = 1 + len(pdu)
        return (
            txn.to_bytes(2, "big")
            + b"\x00\x00"
            + length.to_bytes(2, "big")
            + bytes([unit])
            + pdu
        )
