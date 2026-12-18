"""Codec registry and content-format detection.

The rest of FrameWright asks this registry for a codec by name; nothing else
imports a concrete codec (DESIGN_SPEC §3.2).
"""
from __future__ import annotations

from .ascii import AsciiCodec, _looks_ascii
from .base import FrameCodec, RawSlice
from .rtu import RtuCodec
from .tcp import TcpCodec

FORMATS = ("rtu", "ascii", "tcp")

_CODECS: dict[str, FrameCodec] = {
    "rtu": RtuCodec(),
    "ascii": AsciiCodec(),
    "tcp": TcpCodec(),
}


def get_codec(name: str) -> FrameCodec:
    try:
        return _CODECS[name]
    except KeyError as exc:  # pragma: no cover - guarded by the CLI choices
        raise ValueError(f"unknown content format: {name!r}") from exc


def detect_content_format(data: bytes) -> str:
    """Pick the most plausible wire format for ``data`` (``--format auto``)."""
    if not data:
        return "rtu"
    if data[:1] == b":":
        return "ascii"
    if _looks_ascii(data):
        return "ascii"
    if len(data) < 8 or data[2:4] != b"\x00\x00":
        return "rtu"
    declared = (data[4] << 8) | data[5]
    if not (2 <= declared <= 254 and len(data) >= 6 + declared):
        return "rtu"
    # Both readings can fit the first bytes (a read request such as
    # 01 03 00 00 00 02 ... also parses as txn=0x0103, protocol 0, length 2).
    # Score the first frame under each codec and take the cleaner reading.
    tcp_slice = next(_CODECS["tcp"].iter_slices(data), None)
    rtu_slice = next(_CODECS["rtu"].iter_slices(data), None)
    if tcp_slice is None or rtu_slice is None:
        return "rtu"
    tcp_frame = _CODECS["tcp"].parse(tcp_slice, 0)
    rtu_frame = _CODECS["rtu"].parse(rtu_slice, 0)
    tcp_errors = sum(1 for f in tcp_frame.findings if f.severity == "error")
    rtu_errors = sum(1 for f in rtu_frame.findings if f.severity == "error")
    if tcp_errors < rtu_errors:
        return "tcp"
    if rtu_errors < tcp_errors:
        return "rtu"
    return "tcp"


__all__ = ["FORMATS", "FrameCodec", "RawSlice", "get_codec", "detect_content_format"]
