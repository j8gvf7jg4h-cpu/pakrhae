"""Integrity checks: CRC-16/MODBUS, ASCII LRC and repair hypotheses.

Standard library only.  No I/O.

Specification constants (DESIGN_SPEC §6):
* CRC-16/MODBUS — reflected polynomial 0xA001, initial value 0xFFFF, no final
  XOR, transmitted low byte first (Modbus over Serial Line V1.02 §6.2.2).
* LRC — two's complement of the byte sum, excluding the start colon and the
  terminator (Modbus over Serial Line V1.02 §6.1).
"""
from __future__ import annotations

from typing import Iterable


def _build_table() -> tuple[int, ...]:
    table: list[int] = []
    for value in range(256):
        crc = value
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
        table.append(crc & 0xFFFF)
    return tuple(table)


_CRC_TABLE: tuple[int, ...] = _build_table()


def crc16(data: bytes, init: int = 0xFFFF) -> int:
    """CRC-16/MODBUS over ``data``."""
    crc = init & 0xFFFF
    table = _CRC_TABLE
    for byte in data:
        crc = (crc >> 8) ^ table[(crc ^ byte) & 0xFF]
    return crc & 0xFFFF


def crc16_step(crc: int, byte: int) -> int:
    """Advance a running CRC by one byte (used for incremental boundary search)."""
    return ((crc >> 8) ^ _CRC_TABLE[(crc ^ byte) & 0xFF]) & 0xFFFF


def crc16_of(data: bytes, start: int, end: int, init: int = 0xFFFF) -> int:
    """CRC-16/MODBUS over ``data[start:end]`` without copying the slice."""
    crc = init & 0xFFFF
    table = _CRC_TABLE
    for i in range(start, end):
        crc = (crc >> 8) ^ table[(crc ^ data[i]) & 0xFF]
    return crc & 0xFFFF


def crc_bytes(crc: int) -> bytes:
    """Transmit order: low byte first."""
    return bytes((crc & 0xFF, (crc >> 8) & 0xFF))


def transmitted_crc(frame: bytes) -> int:
    """The CRC field of an RTU frame, low byte first, as an integer."""
    return frame[-2] | (frame[-1] << 8)


def lrc(data: bytes) -> int:
    """ASCII LRC: two's complement of the byte sum."""
    return (-sum(data)) & 0xFF


def crc_hypotheses(frame: bytes, transmitted: int) -> list[str]:
    """Return repair hints for an E_CRC frame, each only when it validates.

    A hint is a hypothesis, produced only when the alternative computation
    actually matches the CRC bytes that arrived (DESIGN_SPEC §5.3).
    """
    hints: list[str] = []
    if len(frame) < 4:
        return hints
    payload = frame[:-2]

    # CRC bytes transmitted high byte first (word swap).
    swapped = ((transmitted & 0xFF) << 8) | (transmitted >> 8)
    if crc16(payload) == swapped:
        hints.append("swap_crc_bytes")

    # CRC computed over the PDU only, address byte excluded.
    if len(payload) > 1 and crc16(payload[1:]) == transmitted:
        hints.append("crc_scope_excludes_address")

    # CRC computed with initial value 0x0000 instead of 0xFFFF.
    if crc16(payload, init=0x0000) == transmitted:
        hints.append("crc_init_should_be_ffff")

    # The bytes look like a Modbus TCP frame rather than RTU: protocol 0,
    # a length that matches the frame, a valid unit id and a plausible
    # function byte at the TCP offset.
    if len(frame) >= 9 and frame[2:4] == b"\x00\x00":
        declared = (frame[4] << 8) | frame[5]
        if (
            2 <= declared <= 254
            and 6 + declared == len(frame)
            and frame[6] <= 247
            and (frame[7] & 0x7F) in (1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 15, 16, 17, 20, 21, 22, 23, 24, 43)
        ):
            hints.append("looks_like_tcp")

    return hints


def looks_like_rtu(frame: bytes) -> bool:
    """True when ``frame`` carries a valid CRC-16/MODBUS in its last two bytes."""
    if len(frame) < 4:
        return False
    return crc16(frame[:-2]) == transmitted_crc(frame)


def dedupe(items: Iterable[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out
