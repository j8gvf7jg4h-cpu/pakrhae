"""Core data model: Frame, Field, Finding, Report.

Pure data with no I/O and no imports from other FrameWright packages.
Every offset in this model is a byte offset from the start of the capture
(DESIGN_SPEC §3.4), so a finding can always be pointed at the original file.
"""
from __future__ import annotations

from dataclasses import dataclass, field as dc_field
from typing import Any

SCHEMA_VERSION = "1"

# Severity for every diagnostic code.  A code that is not listed here is a
# programming error, not an input problem.
CODE_SEVERITY: dict[str, str] = {
    "E_EMPTY": "error",
    "E_TRUNCATED_MIN": "error",
    "E_TRUNCATED_PDU": "error",
    "E_TRAILING_BYTES": "error",
    "E_SYNC_LOSS": "error",
    "E_CRC": "error",
    "E_LRC": "error",
    "E_ASCII_FRAME": "error",
    "E_UNIT_RANGE": "error",
    "E_UNIT_BROADCAST_RESPONSE": "error",
    "E_UNIT_MISMATCH": "error",
    "E_FUNC_RESERVED": "error",
    "E_FUNC_UNKNOWN": "error",
    "E_FUNC_UNSUPPORTED": "error",
    "E_QUANTITY_ZERO": "error",
    "E_QUANTITY_OVER_LIMIT": "error",
    "E_BYTE_COUNT_MISMATCH": "error",
    "E_EXCEPTION_CODE_UNKNOWN": "error",
    "E_EXCEPTION_PAYLOAD": "error",
    "E_PROTOCOL_ID": "error",
    "E_LENGTH_DECLARED_MISMATCH": "error",
    "E_LENGTH_OVER_LIMIT": "error",
    "E_VALUE_NOT_FINITE": "error",
    "E_VALUE_RANGE": "error",
    "E_MAP_UNKNOWN_REF": "error",
    "E_MAP_INVALID": "error",
    "E_INPUT_ENCODING": "error",
    "E_IO": "error",
    "W_TIMING_GAP": "warning",
    "W_TIMESTAMP_ORDER": "warning",
    "W_UNIT_BROADCAST": "warning",
    "W_UNIT_ZERO_TCP": "warning",
    "W_TXN_REUSED": "warning",
    "W_SUBNORMAL": "warning",
}

# Reporting order from DESIGN_SPEC §5.1.  Integrity outranks function codes
# because a corrupted frame rarely keeps a meaningful function code: reporting
# "unknown function 0x41" when the true cause is one flipped bit sends the
# engineer in the wrong direction.
PRECEDENCE: tuple[str, ...] = (
    # 1. capture level
    "E_IO",
    "E_INPUT_ENCODING",
    "E_EMPTY",
    # 2. boundaries
    "E_SYNC_LOSS",
    "E_TRAILING_BYTES",
    "E_TRUNCATED_MIN",
    # 3. TCP header
    "E_PROTOCOL_ID",
    "E_LENGTH_OVER_LIMIT",
    "E_LENGTH_DECLARED_MISMATCH",
    "E_TRUNCATED_PDU",
    # 4. integrity
    "E_CRC",
    "E_LRC",
    "E_ASCII_FRAME",
    # 5. addressing
    "E_UNIT_RANGE",
    "E_UNIT_BROADCAST_RESPONSE",
    "E_UNIT_MISMATCH",
    # 6. function
    "E_FUNC_RESERVED",
    "E_FUNC_UNKNOWN",
    "E_FUNC_UNSUPPORTED",
    # 7. semantics
    "E_QUANTITY_ZERO",
    "E_QUANTITY_OVER_LIMIT",
    "E_BYTE_COUNT_MISMATCH",
    "E_EXCEPTION_PAYLOAD",
    "E_EXCEPTION_CODE_UNKNOWN",
    # 8. payload and map
    "E_MAP_INVALID",
    "E_MAP_UNKNOWN_REF",
    "E_VALUE_RANGE",
    "E_VALUE_NOT_FINITE",
    # 9. warnings
    "W_TIMING_GAP",
    "W_TIMESTAMP_ORDER",
    "W_UNIT_BROADCAST",
    "W_UNIT_ZERO_TCP",
    "W_TXN_REUSED",
    "W_SUBNORMAL",
)

PRECEDENCE_INDEX: dict[str, int] = {code: i for i, code in enumerate(PRECEDENCE)}


@dataclass
class Field:
    """One decoded field of a frame.

    ``start`` and ``length`` are absolute capture byte offsets; for ASCII frames
    one field byte occupies two text characters, which ``length`` reflects.
    """

    name: str
    start: int
    length: int
    value: Any
    display: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "start": self.start,
            "length": self.length,
            "value": self.value,
        }
        if self.display is not None:
            out["display"] = self.display
        return out


@dataclass
class Finding:
    """A single diagnostic finding on a frame."""

    code: str
    message: str
    field: str | None = None
    start: int | None = None
    end: int | None = None
    rule: str = ""
    hints: list[str] = dc_field(default_factory=list)
    computed_crc: int | None = None
    expected_crc: int | None = None
    computed_lrc: int | None = None
    expected_lrc: int | None = None

    @property
    def severity(self) -> str:
        return CODE_SEVERITY.get(self.code, "error")

    def add_hint(self, hint: str) -> None:
        if hint not in self.hints:
            self.hints.append(hint)


@dataclass
class Frame:
    """One frame (or one unparseable span) found in a capture."""

    index: int
    offset: int
    length: int
    format: str
    unit: int | None = None
    function: int | None = None
    kind: str = "unparsed"  # request | response | exception | unparsed
    fields: list[Field] = dc_field(default_factory=list)
    findings: list[Finding] = dc_field(default_factory=list)
    decoded: list[dict[str, Any]] = dc_field(default_factory=list)
    ts: float | None = None
    byte_ts: list[float] | None = None
    direction: str | None = None
    transaction: int | None = None
    quantity: int | None = None
    address: int | None = None
    byte_count: int | None = None
    values: bytes | None = None
    payload: bytes = b""
    raw: bytes = b""

    # -- derived verdict -------------------------------------------------
    @property
    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (PRECEDENCE_INDEX.get(f.code, len(PRECEDENCE)),),
        )

    @property
    def primary_finding(self) -> Finding | None:
        errors = [f for f in self.sorted_findings if f.severity == "error"]
        if errors:
            return errors[0]
        warnings = [f for f in self.sorted_findings if f.severity == "warning"]
        if warnings:
            return warnings[0]
        return None

    @property
    def verdict(self) -> str:
        severities = {f.severity for f in self.findings}
        if "error" in severities:
            return "error"
        if "warning" in severities:
            return "warning"
        return "ok"

    @property
    def code(self) -> str:
        primary = self.primary_finding
        return primary.code if primary is not None else "OK"

    @property
    def message(self) -> str:
        primary = self.primary_finding
        return primary.message if primary is not None else "accepted"

    @property
    def hints(self) -> list[str]:
        out: list[str] = []
        for f in self.sorted_findings:
            for h in f.hints:
                if h not in out:
                    out.append(h)
        return out

    # -- serialisation ---------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        primary = self.primary_finding
        field_offsets: dict[str, list[int]] = {}
        for f in self.sorted_findings:
            if f.field is not None and f.start is not None and f.end is not None:
                field_offsets.setdefault(f.field, [f.start, f.end])
        evidence: dict[str, Any] = {
            "field_offsets": field_offsets,
            "rule": primary.rule if primary is not None else "",
        }
        if primary is not None:
            if primary.computed_crc is not None:
                evidence["computed_crc"] = f"0x{primary.computed_crc:04X}"
            if primary.expected_crc is not None:
                evidence["expected_crc"] = f"0x{primary.expected_crc:04X}"
            if primary.computed_lrc is not None:
                evidence["computed_lrc"] = f"0x{primary.computed_lrc:02X}"
            if primary.expected_lrc is not None:
                evidence["expected_lrc"] = f"0x{primary.expected_lrc:02X}"
        out: dict[str, Any] = {
            "index": self.index,
            "offset": self.offset,
            "length": self.length,
            "unit": self.unit,
            "function": self.function,
            "kind": self.kind,
            "verdict": self.verdict,
            "code": self.code,
            "message": self.message,
            "evidence": evidence,
            "hints": self.hints,
        }
        if self.decoded:
            out["decoded"] = self.decoded
        if self.ts is not None:
            out["ts"] = self.ts
        if self.transaction is not None:
            out["transaction"] = self.transaction
        return out


@dataclass
class CaptureInfo:
    name: str
    format: str
    bytes: int
    frames: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "format": self.format,
            "bytes": self.bytes,
            "frames": self.frames,
        }


@dataclass
class Summary:
    accepted: int = 0
    warnings: int = 0
    errors: int = 0
    by_code: dict[str, int] = dc_field(default_factory=dict)
    by_unit: dict[str, dict[str, int]] = dc_field(default_factory=dict)
    timing: dict[str, Any] = dc_field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "warnings": self.warnings,
            "errors": self.errors,
            "by_code": self.by_code,
            "by_unit": self.by_unit,
            "timing": self.timing,
        }


@dataclass
class Report:
    capture: CaptureInfo
    summary: Summary
    frames: list[Frame] = dc_field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "capture": self.capture.to_dict(),
            "summary": self.summary.to_dict(),
            "frames": [f.to_dict() for f in self.frames],
        }
