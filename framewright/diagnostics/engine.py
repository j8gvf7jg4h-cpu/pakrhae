"""Streaming diagnostic engine.

Turns a capture (bytes + optional per-record timestamps) into Frame objects.
Cross-frame state — request/response pairing, transaction-id reuse, timing —
lives here because a single frame cannot know it (DESIGN_SPEC §3.3).

The iterator is lazy: memory stays bounded by one frame, so a 10 MB capture of
1.3 million frames streams through without holding the report in memory.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterator

from ..codec import detect_content_format, get_codec
from ..decode import RegisterMap, decode_response
from ..model import Field, Finding, Frame, Summary
from . import RULES

READ_FUNCTIONS = frozenset({1, 2, 3, 4})


@dataclass
class Pending:
    unit: int
    function: int
    address: int | None = None
    quantity: int | None = None


def char_time_ms(baud: int) -> float:
    # 11 bits per character: start + 8 data + parity + stop (serial line V1.02 §2.5.1.1)
    return 11.0 / float(baud) * 1000.0


def silent_interval_ms(baud: int) -> float:
    return 3.5 * char_time_ms(baud)


def within_frame_gap_ms(baud: int) -> float:
    return 1.5 * char_time_ms(baud)


def timing_info(captures_has_ts: bool, baud: int | None) -> dict:
    if baud is None:
        return {"checked": False, "baud": None, "reason": "baud rate not specified (use --baud)"}
    if not captures_has_ts:
        return {"checked": False, "baud": baud, "reason": "no timestamps in capture"}
    return {"checked": True, "baud": baud, "reason": None}


def _field(frame: Frame, name: str) -> Field | None:
    for f in frame.fields:
        if f.name == name:
            return f
    return None


def _add_finding(frame: Frame, code: str, message: str, field_name: str | None = None,
                 start: int | None = None, end: int | None = None) -> None:
    frame.findings.append(
        Finding(
            code=code,
            message=message,
            field=field_name,
            start=start,
            end=end,
            rule=RULES.get(code, ""),
        )
    )


def analyse(
    data: bytes,
    *,
    content_format: str = "auto",
    timestamps: dict | None = None,
    regmap: RegisterMap | None = None,
    baud: int | None = None,
    fail_fast: bool = False,
) -> Iterator[Frame]:
    """Yield one Frame per slice; never raises on hostile input."""
    timestamps = timestamps or {}
    fmt = detect_content_format(data) if content_format == "auto" else content_format
    codec = get_codec(fmt)

    if not data:
        frame = Frame(index=0, offset=0, length=0, format=fmt, kind="unparsed")
        _add_finding(frame, "E_EMPTY", "Capture holds no bytes at all", "frame", 0, 0)
        yield frame
        return

    pending: Pending | None = None
    txn_seen: set[int] = set()
    prev_ts: float | None = None
    prev_len = 0
    prev_offset = 0
    prev_had_ts = False
    t_char = char_time_ms(baud) if baud else 0.0
    t35 = silent_interval_ms(baud) if baud else 0.0
    t15 = within_frame_gap_ms(baud) if baud else 0.0

    for index, sl in enumerate(codec.iter_slices(data)):
        frame = codec.parse(sl, index, pending)
        ts_entry = timestamps.get(sl.offset)
        if ts_entry is not None:
            frame.ts, frame.byte_ts = ts_entry

        # ---- timestamp order and timing -------------------------------
        if frame.ts is not None and prev_had_ts and prev_ts is not None:
            if frame.ts < prev_ts:
                _add_finding(
                    frame,
                    "W_TIMESTAMP_ORDER",
                    f"Timestamp {frame.ts:.3f} ms runs backwards (previous frame at {prev_ts:.3f} ms)",
                    "frame",
                    frame.offset,
                    frame.offset + frame.length,
                )
            elif baud is not None and fmt in ("rtu", "ascii"):
                gap = frame.ts - (prev_ts + prev_len * t_char)
                if gap < t35:
                    _add_finding(
                        frame,
                        "W_TIMING_GAP",
                        f"Inter-frame gap {gap:.3f} ms is under the {t35:.3f} ms silent interval "
                        f"at {baud} baud",
                        "frame",
                        frame.offset,
                        frame.offset + min(frame.length, 1),
                    )
                    frame.findings[-1].add_hint("gap_below_silent_interval")

        if baud is not None and frame.byte_ts and fmt in ("rtu", "ascii"):
            bt = frame.byte_ts
            for k in range(1, min(len(bt), frame.length)):
                delta = bt[k] - bt[k - 1]
                if delta > t15:
                    _add_finding(
                        frame,
                        "W_TIMING_GAP",
                        f"Byte gap {delta:.3f} ms inside the frame at byte {k} exceeds the "
                        f"{t15:.3f} ms t1.5 limit at {baud} baud",
                        "frame",
                        frame.offset + k - 1,
                        frame.offset + k + 1,
                    )
                    frame.findings[-1].add_hint("gap_below_silent_interval")
                    break

        # ---- transaction-id reuse (TCP) --------------------------------
        if frame.transaction is not None and frame.unit is not None:
            if frame.transaction in txn_seen:
                _add_finding(
                    frame,
                    "W_TXN_REUSED",
                    f"Transaction id 0x{frame.transaction:04X} was already used earlier in this capture",
                    "transaction",
                    frame.offset,
                    frame.offset + 2,
                )
            else:
                txn_seen.add(frame.transaction)

        # ---- pairing and response checks -------------------------------
        if frame.kind in ("response", "exception"):
            if pending is not None:
                if frame.unit is not None and frame.unit != 0 and frame.unit != pending.unit:
                    unit_field = _field(frame, "unit")
                    _add_finding(
                        frame,
                        "E_UNIT_MISMATCH",
                        f"Response unit id {frame.unit} differs from the request unit id {pending.unit} "
                        "it answers",
                        "unit",
                        unit_field.start if unit_field else frame.offset,
                        (unit_field.start + unit_field.length) if unit_field else frame.offset + 1,
                    )
                if (
                    frame.kind == "response"
                    and pending.function == frame.function
                    and frame.function in READ_FUNCTIONS
                    and frame.byte_count is not None
                    and pending.quantity is not None
                    and pending.quantity > 0
                ):
                    if frame.function in (3, 4):
                        expected = pending.quantity * 2
                    else:
                        expected = (pending.quantity + 7) // 8
                    if frame.byte_count != expected:
                        bc_field = _field(frame, "byte_count")
                        _add_finding(
                            frame,
                            "E_BYTE_COUNT_MISMATCH",
                            f"Response byte count {frame.byte_count} disagrees with the {pending.quantity} "
                            f"items requested (expected {expected} bytes)",
                            "byte_count",
                            bc_field.start if bc_field else frame.offset,
                            (bc_field.start + bc_field.length) if bc_field else frame.offset + 1,
                        )
                # ---- register-map decoding -----------------------------
                if (
                    regmap is not None
                    and frame.kind == "response"
                    and frame.function in (3, 4)
                    and frame.values is not None
                    and pending.unit == frame.unit
                    and pending.function == frame.function
                    and pending.address is not None
                    and pending.quantity
                ):
                    data_field = _field(frame, "data")
                    if data_field is not None:
                        step = 2 if fmt == "ascii" else 1
                        outcome = decode_response(
                            regmap,
                            frame.unit,
                            frame.function,
                            pending.address,
                            pending.quantity,
                            frame.values,
                            data_start=data_field.start,
                            data_step=step,
                        )
                        frame.decoded = outcome.decoded
                        frame.findings.extend(outcome.findings)
            pending = None
        elif frame.kind == "request" and frame.unit is not None and frame.function is not None:
            pending = Pending(
                unit=frame.unit,
                function=frame.function,
                address=frame.address,
                quantity=frame.quantity,
            )

        # ---- timing state update --------------------------------------
        if frame.ts is not None:
            prev_ts = frame.ts
            prev_len = frame.length
            prev_offset = frame.offset
            prev_had_ts = True
        else:
            prev_had_ts = False

        yield frame
        if fail_fast and frame.verdict == "error":
            return


def summarize_frames(frames, timing: dict) -> Summary:
    """Aggregate frames into a Summary.  Consumes the iterable."""
    summary = Summary(timing=timing)
    for frame in frames:
        verdict = frame.verdict
        if verdict == "ok":
            summary.accepted += 1
        elif verdict == "warning":
            summary.warnings += 1
        else:
            summary.errors += 1
        summary.by_code[frame.code] = summary.by_code.get(frame.code, 0) + 1
        key = str(frame.unit) if frame.unit is not None else "unknown"
        unit_stats = summary.by_unit.setdefault(
            key, {"frames": 0, "ok": 0, "warnings": 0, "errors": 0}
        )
        unit_stats["frames"] += 1
        if verdict == "ok":
            unit_stats["ok"] += 1
        elif verdict == "warning":
            unit_stats["warnings"] += 1
        else:
            unit_stats["errors"] += 1
    summary.by_code = dict(sorted(summary.by_code.items()))
    summary.by_unit = dict(
        sorted(
            summary.by_unit.items(),
            key=lambda kv: (kv[0] == "unknown", int(kv[0]) if kv[0].isdigit() else 0),
        )
    )
    return summary
