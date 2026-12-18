"""Diagnostic model: stable code table, rule citations, severity, messages.

The body of the diagnostic engine lives in ``engine.py``; this package exports
both.  Keeping the code table in one place is what lets every code be tested
for "fires here" and "silent there" (DESIGN_SPEC §8.4).
"""
from __future__ import annotations

from ..model import CODE_SEVERITY, PRECEDENCE, PRECEDENCE_INDEX
from ..model import Finding

# rule: the specification clause a finding cites (DESIGN_SPEC §5.3).
RULES: dict[str, str] = {
    "E_EMPTY": "FrameWright capture contract §1: a capture must contain at least one byte",
    "E_TRUNCATED_MIN": "Modbus over Serial Line V1.02 §2.5.1.1 (ADU >= 4 bytes)",
    "E_TRUNCATED_PDU": "Modbus Application Protocol V1.1b3 §4.3 (PDU length)",
    "E_TRAILING_BYTES": "Modbus over Serial Line V1.02 §2.5.1.1 (frame boundary)",
    "E_SYNC_LOSS": "Modbus over Serial Line V1.02 §2.5.1.1 (frame boundary)",
    "E_CRC": "Modbus over Serial Line V1.02 §6.2.2 (CRC-16/MODBUS)",
    "E_LRC": "Modbus over Serial Line V1.02 §6.1 (LRC)",
    "E_ASCII_FRAME": "Modbus over Serial Line V1.02 §6.1 (ASCII framing)",
    "E_UNIT_RANGE": "Modbus over Serial Line V1.02 §2.2 (addressable range 0-247)",
    "E_UNIT_BROADCAST_RESPONSE": "Modbus over Serial Line V1.02 §2.2 (broadcast)",
    "E_UNIT_MISMATCH": "Modbus Application Protocol V1.1b3 §4.3 (request/response pairing)",
    "E_FUNC_RESERVED": "Modbus Application Protocol V1.1b3 §5.1 (function code ranges)",
    "E_FUNC_UNKNOWN": "Modbus Application Protocol V1.1b3 §5.1 (function code ranges)",
    "E_FUNC_UNSUPPORTED": "Modbus Application Protocol V1.1b3 §6 (function code definition)",
    "E_QUANTITY_ZERO": "Modbus Application Protocol V1.1b3 §6.1-6.4 (quantity)",
    "E_QUANTITY_OVER_LIMIT": "Modbus Application Protocol V1.1b3 §6.1-6.4 (quantity limits)",
    "E_BYTE_COUNT_MISMATCH": "Modbus Application Protocol V1.1b3 §6.1-6.4 (byte count)",
    "E_EXCEPTION_CODE_UNKNOWN": "Modbus Application Protocol V1.1b3 §7 (exception codes)",
    "E_EXCEPTION_PAYLOAD": "Modbus Application Protocol V1.1b3 §7 (exception PDU is 2 bytes)",
    "E_PROTOCOL_ID": "Modbus Messaging on TCP/IP V1.0b §3.1.3 (protocol identifier)",
    "E_LENGTH_DECLARED_MISMATCH": "Modbus Messaging on TCP/IP V1.0b §3.1.3 (length field)",
    "E_LENGTH_OVER_LIMIT": "Modbus Messaging on TCP/IP V1.0b §3.1.3 (length field, 254 max)",
    "E_VALUE_NOT_FINITE": "IEEE 754-2008 §3.4 (NaN and infinity)",
    "E_VALUE_RANGE": "FrameWright register map §4 (declared minimum/maximum)",
    "E_MAP_UNKNOWN_REF": "FrameWright register map §4 (address lookup)",
    "E_MAP_INVALID": "FrameWright register map §4 (map schema)",
    "E_INPUT_ENCODING": "FrameWright capture contract §2 (encoding)",
    "E_IO": "FrameWright capture contract §1 (input path)",
    "W_TIMING_GAP": "Modbus over Serial Line V1.02 §2.5.1.1 (t3.5 silent interval)",
    "W_TIMESTAMP_ORDER": "FrameWright capture contract §2 (timestamp order)",
    "W_UNIT_BROADCAST": "Modbus over Serial Line V1.02 §2.2 (broadcast request)",
    "W_UNIT_ZERO_TCP": "Modbus Messaging on TCP/IP V1.0b §3.1.3 (unit identifier 0)",
    "W_TXN_REUSED": "Modbus Messaging on TCP/IP V1.0b §3.1.3 (transaction identifier)",
    "W_SUBNORMAL": "IEEE 754-2008 §3.4 (subnormal numbers)",
}

__all__ = [
    "RULES",
    "CODE_SEVERITY",
    "PRECEDENCE",
    "PRECEDENCE_INDEX",
    "Finding",
]
