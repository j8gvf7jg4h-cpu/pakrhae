"""Independent test oracle for FrameWright.

Nothing in this module imports FrameWright.  It is a second, deliberately naive
implementation of the specification arithmetic (bitwise CRC, plain LRC, frame
constructors) written so that expected values never come from a run of the
program under test (DESIGN_SPEC §8.1).

The published vectors in ``PUBLISHED`` are copied from DESIGN_SPEC §6.1 and
were hand-derived during planning; ``test_oracle_matches_published_vectors``
proves this oracle agrees with them before any other test trusts it.
"""
from __future__ import annotations

import json
from typing import Iterable

# DESIGN_SPEC §6.1 golden vectors, exactly as written in the planning document.
PUBLISHED = {
    "read2": "01 03 00 00 00 02 C4 0B",
    "read1": "01 03 00 00 00 01 84 0A",
    "spec_example": "11 03 00 6B 00 03 76 87",
    "response2": "01 03 04 00 0A 00 0B 9B F6",
    "ascii_example": "3A 31 31 30 33 30 30 36 42 30 30 30 33 37 45 0D 0A",
    "exception02": "01 83 02 C0 F1",
    "quantity_zero": "01 03 00 00 00 00 45 CA",
}


def H(text: str) -> bytes:
    return bytes.fromhex(text.replace(" ", ""))


def crc16(data: bytes, init: int = 0xFFFF) -> int:
    """Bitwise CRC-16/MODBUS (reflected 0xA001, init 0xFFFF, no final XOR)."""
    crc = init & 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc & 0xFFFF


def crc_bytes(value: int) -> bytes:
    """Transmit order is low byte first."""
    return bytes((value & 0xFF, (value >> 8) & 0xFF))


def rtu(unit: int, func: int, body: bytes = b"", *, crc: int | None = None) -> bytes:
    payload = bytes([unit, func]) + body
    value = crc16(payload) if crc is None else crc
    return payload + crc_bytes(value)


def rtu_raw(payload: bytes, crc_init: int = 0xFFFF) -> bytes:
    return payload + crc_bytes(crc16(payload, init=crc_init))


def lrc(data: bytes) -> int:
    return (-sum(data)) & 0xFF


def ascii_frame(unit: int, func: int, body: bytes = b"") -> bytes:
    payload = bytes([unit, func]) + body + bytes([lrc(bytes([unit, func]) + body)])
    return b":" + payload.hex().upper().encode("ascii") + b"\r\n"


def ascii_from_bytes(payload: bytes) -> bytes:
    return b":" + payload.hex().upper().encode("ascii") + b"\r\n"


def tcp(
    txn: int,
    unit: int,
    func: int,
    body: bytes = b"",
    *,
    protocol: int = 0,
    length: int | None = None,
    pdu_extra: bytes = b"",
) -> bytes:
    pdu = bytes([func]) + body + pdu_extra
    declared = (1 + len(pdu)) if length is None else length
    return (
        txn.to_bytes(2, "big")
        + protocol.to_bytes(2, "big")
        + declared.to_bytes(2, "big")
        + bytes([unit])
        + pdu
    )


def hex_text(frames: Iterable[bytes]) -> str:
    return "\n".join(f.hex(" ").upper() for f in frames) + "\n"


def hex_text_timed(items: Iterable[tuple[str, bytes]]) -> str:
    return "\n".join(f"[{clock}] {frame.hex(' ').upper()}" for clock, frame in items) + "\n"


def jsonl_text(records: list[dict]) -> str:
    return "\n".join(json.dumps(r) for r in records) + "\n"


def read_request(unit: int = 1, func: int = 3, address: int = 0, quantity: int = 2) -> bytes:
    body = address.to_bytes(2, "big") + quantity.to_bytes(2, "big")
    return rtu(unit, func, body)


def read_response(unit: int = 1, func: int = 3, data: bytes = b"\x00\x0A\x00\x0B") -> bytes:
    return rtu(unit, func, bytes([len(data)]) + data)


def map_obj(registers: list[dict], unit: int = 1, name: str = "test unit") -> dict:
    return {"schema_version": "1", "units": [{"id": unit, "name": name, "registers": registers}]}
