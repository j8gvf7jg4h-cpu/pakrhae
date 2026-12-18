"""Capture readers: raw binary, hex text (optional timestamps) and JSONL.

Refusals are explicit: a UTF-8 byte-order mark, UTF-16 content or a stray
non-hex character is reported with its line and column (or byte offset), never
silently skipped (DESIGN_SPEC §4.2).

The module has no dependencies on other FrameWright packages.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

UTF8_BOM = b"\xef\xbb\xbf"
UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")
_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")


class CaptureError(Exception):
    """A capture could not be read or decoded (maps to exit code 2)."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        offset: int | None = None,
        line: int | None = None,
        column: int | None = None,
    ):
        super().__init__(message)
        self.code = code
        self.message = message
        self.offset = offset
        self.line = line
        self.column = column

    def format(self) -> str:
        where = ""
        if self.line is not None:
            where = f" (line {self.line}"
            if self.column is not None:
                where += f", column {self.column}"
            where += ")"
        elif self.offset is not None:
            where = f" (byte offset {self.offset})"
        return f"{self.code}: {self.message}{where}"


@dataclass
class Capture:
    data: bytes
    container: str  # "binary" | "hex" | "jsonl"
    source: str = ""
    # start byte offset of a record -> (frame timestamp ms, optional byte timestamps ms)
    timestamps: dict[int, tuple[float | None, list[float] | None]] = field(default_factory=dict)

    @property
    def has_timestamps(self) -> bool:
        return any(ts is not None for ts, _ in self.timestamps.values())


def read_capture(path: str) -> Capture:
    """Read a capture file from disk.  Raises CaptureError(E_IO / E_INPUT_ENCODING)."""
    if not os.path.exists(path):
        raise CaptureError("E_IO", f"Input path does not exist: {path}")
    if os.path.isdir(path):
        raise CaptureError("E_IO", f"Input path is a directory, not a file: {path}")
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise CaptureError("E_IO", f"Cannot read {path}: {exc}") from exc
    cap = parse_capture_bytes(raw, source=os.path.basename(path))
    return cap


def parse_capture_bytes(raw: bytes, source: str = "") -> Capture:
    """Detect the capture container and decode it."""
    if len(raw) == 0:
        return Capture(data=b"", container="binary", source=source)

    # UTF-16 (BOM or NUL-interleaved ASCII) is refused explicitly.
    if raw[:2] in UTF16_BOMS:
        raise CaptureError(
            "E_INPUT_ENCODING",
            "Capture starts with a UTF-16 byte-order mark; only UTF-8 text (hex/JSONL) or raw binary is accepted",
            offset=0,
        )
    if len(raw) >= 4 and _looks_like_utf16(raw):
        raise CaptureError(
            "E_INPUT_ENCODING",
            "Capture looks like UTF-16 text (NUL bytes interleaved with ASCII); only UTF-8 is accepted",
            offset=0,
        )
    if raw.startswith(UTF8_BOM):
        raise CaptureError(
            "E_INPUT_ENCODING",
            "Capture starts with a UTF-8 byte-order mark (EF BB BF); remove it before parsing",
            offset=0,
        )

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        # DESIGN_SPEC §4.2: a file that is not decodable as UTF-8 text is raw binary.
        return Capture(data=raw, container="binary", source=source)

    # A raw binary capture can coincidentally decode as UTF-8; control bytes
    # other than tab/CR/LF prove it is binary.
    binary_like = any((ord(ch) < 32 and ch not in "\t\r\n") or ord(ch) == 127 for ch in text)
    if binary_like:
        return Capture(data=raw, container="binary", source=source)

    stripped = text.lstrip()
    if stripped.startswith("{"):
        return _parse_jsonl(text, source)
    if stripped.startswith(":"):
        # Raw text of ASCII frames rather than hex text: pass through as bytes.
        return Capture(data=raw, container="binary", source=source)
    if stripped == "":
        return Capture(data=b"", container="hex", source=source)
    return _parse_hex_text(text, source)


def _looks_like_utf16(raw: bytes) -> bool:
    """True when one byte lane is mostly NUL and the other mostly printable ASCII."""
    if len(raw) < 4:
        return False
    even = raw[0::2]
    odd = raw[1::2]
    for hi, lo in ((odd, even), (even, odd)):
        if not hi or not lo:
            continue
        zeros = hi.count(b"\x00")
        printable = sum(1 for b in lo if 32 <= b < 127 or b in (9, 10, 13))
        if zeros >= len(hi) * 0.6 and printable >= len(lo) * 0.8:
            return True
    return False


def _line_col(text: str, index: int) -> tuple[int, int]:
    line = text.count("\n", 0, index) + 1
    last_nl = text.rfind("\n", 0, index)
    column = index - last_nl
    return line, column


def _parse_hex_text(text: str, source: str) -> Capture:
    data = bytearray()
    timestamps: dict[int, tuple[float | None, list[float] | None]] = {}
    lines = text.splitlines()
    pos = 0  # character index into text, for line/column reporting
    for lineno, line in enumerate(lines, 1):
        line_start = pos
        pos += len(line) + 1  # splitlines drops the terminator; +1 approximates \n
        if not line.strip():
            continue
        if line.lstrip().startswith("#"):
            continue

        ts_ms: float | None = None
        work = line
        work_offset = 0
        lstripped = work.lstrip()
        if lstripped.startswith("["):
            lead = len(work) - len(lstripped)
            close = work.find("]", lead)
            if close == -1:
                raise CaptureError("E_INPUT_ENCODING", "Unterminated [timestamp] on hex line",
                                   line=lineno, column=lead + 1)
            ts_ms = _parse_clock(work[lead + 1:close], lineno, lead + 1 + len(work[lead + 1:close]) + 1)
            work = work[close + 1:]
            work_offset = close + 1

        hash_idx = work.find("#")
        if hash_idx != -1:
            work = work[:hash_idx]

        clean_chars: list[tuple[str, int]] = []  # (hex char, 1-based column in line)
        for i, ch in enumerate(work):
            if ch in " \t":
                continue
            if ch not in "0123456789abcdefABCDEF":
                col = work_offset + i + 1
                raise CaptureError(
                    "E_INPUT_ENCODING",
                    f"Invalid hex character {ch!r} on hex line {lineno} at column {col}",
                    line=lineno,
                    column=col,
                )
            clean_chars.append((ch, work_offset + i + 1))
        if not clean_chars:
            continue
        if len(clean_chars) % 2 != 0:
            col = clean_chars[-1][1]
            raise CaptureError(
                "E_INPUT_ENCODING",
                f"Odd number of hex digits on hex line {lineno} (last digit at column {col})",
                line=lineno,
                column=col,
            )
        record = bytearray()
        for j in range(0, len(clean_chars), 2):
            record.append(int(clean_chars[j][0] + clean_chars[j + 1][0], 16))
        start = len(data)
        if ts_ms is not None:
            timestamps[start] = (ts_ms, None)
        data.extend(record)
    return Capture(data=bytes(data), container="hex", source=source, timestamps=timestamps)


def _parse_clock(value: str, lineno: int, column: int) -> float:
    """Parse [hh:mm:ss.mmm] into milliseconds of day."""
    parts = value.strip().split(":")
    try:
        if len(parts) != 3:
            raise ValueError
        h = int(parts[0])
        m = int(parts[1])
        s = float(parts[2])
        if not (0 <= h <= 23 and 0 <= m <= 59 and 0 <= s < 60):
            raise ValueError
    except ValueError as exc:
        raise CaptureError(
            "E_INPUT_ENCODING",
            f"Invalid [hh:mm:ss.mmm] timestamp {value!r} on hex line {lineno} at column {column}",
            line=lineno,
            column=column,
        ) from exc
    return ((h * 60 + m) * 60 + s) * 1000.0


def _parse_timestamp_value(value: Any, lineno: int) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError as exc:
            raise CaptureError(
                "E_INPUT_ENCODING",
                f"Invalid timestamp {value!r} on JSONL line {lineno}; expected ISO-8601 with milliseconds",
                line=lineno,
                column=1,
            ) from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp() * 1000.0
    raise CaptureError("E_INPUT_ENCODING", f"Timestamp on JSONL line {lineno} must be a string or number",
                       line=lineno, column=1)


def _parse_jsonl(text: str, source: str) -> Capture:
    data = bytearray()
    timestamps: dict[int, tuple[float | None, list[float] | None]] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise CaptureError(
                "E_INPUT_ENCODING",
                f"Invalid JSON on JSONL line {lineno}: {exc.msg}",
                line=lineno,
                column=exc.colno,
            ) from exc
        if not isinstance(obj, dict) or "bytes_hex" not in obj:
            raise CaptureError(
                "E_INPUT_ENCODING",
                f"JSONL line {lineno} must be an object with a 'bytes_hex' field",
                line=lineno,
                column=1,
            )
        hex_text = obj["bytes_hex"]
        if not isinstance(hex_text, str):
            raise CaptureError("E_INPUT_ENCODING", f"bytes_hex on JSONL line {lineno} must be a string",
                               line=lineno, column=1)
        clean = hex_text.replace(" ", "").replace("\t", "")
        for i, ch in enumerate(clean):
            if ch not in "0123456789abcdefABCDEF":
                raise CaptureError(
                    "E_INPUT_ENCODING",
                    f"Invalid hex character {ch!r} in bytes_hex on JSONL line {lineno} at column {i + 1}",
                    line=lineno,
                    column=i + 1,
                )
        if len(clean) % 2 != 0:
            raise CaptureError("E_INPUT_ENCODING", f"Odd number of hex digits in bytes_hex on JSONL line {lineno}",
                               line=lineno, column=len(clean))
        raw = bytes.fromhex(clean)
        ts_ms: float | None = None
        if obj.get("ts") is not None:
            ts_ms = _parse_timestamp_value(obj["ts"], lineno)
        byte_ts: list[float] | None = None
        raw_byte_ts = obj.get("byte_ts")
        if raw_byte_ts is not None:
            if not isinstance(raw_byte_ts, list) or len(raw_byte_ts) != len(raw):
                raise CaptureError(
                    "E_INPUT_ENCODING",
                    f"byte_ts on JSONL line {lineno} must be a list with one timestamp per byte "
                    f"({len(raw)} expected)",
                    line=lineno,
                    column=1,
                )
            try:
                byte_ts = [float(v) for v in raw_byte_ts]
            except (TypeError, ValueError) as exc:
                raise CaptureError("E_INPUT_ENCODING", f"byte_ts on JSONL line {lineno} must be numeric",
                                   line=lineno, column=1) from exc
            if ts_ms is None:
                ts_ms = byte_ts[0]
        start = len(data)
        if ts_ms is not None:
            timestamps[start] = (ts_ms, byte_ts)
        elif byte_ts is not None:  # pragma: no cover - covered above
            timestamps[start] = (byte_ts[0], byte_ts)
        data.extend(raw)
    return Capture(data=bytes(data), container="jsonl", source=source, timestamps=timestamps)
