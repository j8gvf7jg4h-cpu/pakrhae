"""Replay bench: play a scripted device, inject faults, record a capture.

Demo/bench code only — nothing in the diagnostic path imports this package.
A scenario is a JSON document (schema_version "1")::

    {"schema_version": "1", "name": "Plant demo", "baud": 9600, "gap_ms": 5.0,
     "steps": [
       {"op": "read", "unit": 1, "function": 3, "address": 0, "quantity": 2,
        "values": [231, 655], "faults": {"response": ["crc_swap"]}, "expect": "error"},
       {"op": "write_single", "unit": 1, "function": 6, "address": 10, "value": 1}
     ]}

Faults: "crc_swap" (CRC bytes transmitted high byte first), "flip_bit:<n>",
"truncate:<n>" (drop n trailing bytes), "wrong_crc_init" (CRC computed with
initial value 0x0000).
"""
from __future__ import annotations

import json
import math
from dataclasses import dataclass, field

from ..codec import get_codec
from ..codec.pdu import QUANTITY_LIMITS
from ..diagnostics.engine import char_time_ms
from ..integrity import crc16, crc_bytes


class ScenarioError(Exception):
    pass


@dataclass
class StepOutput:
    step: int
    op: str
    frames: list[bytes] = field(default_factory=list)
    expect: str | None = None


@dataclass
class ReplayResult:
    name: str
    baud: int
    gap_ms: float
    capture_text: str
    steps: list[StepOutput] = field(default_factory=list)
    assertion_failures: list[str] = field(default_factory=list)

    @property
    def total_frames(self) -> int:
        return sum(len(s.frames) for s in self.steps)


def _int(value, where: str, lo: int | None = None, hi: int | None = None) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ScenarioError(f"{where} must be an integer")
    if lo is not None and value < lo or hi is not None and value > hi:
        raise ScenarioError(f"{where} must be in {lo}..{hi}")
    return value


def _rtu(unit: int, func: int, body: bytes) -> bytes:
    payload = bytes([unit, func]) + body
    return payload + crc_bytes(crc16(payload))


def apply_faults(frame: bytes, faults: list[str]) -> bytes:
    """Apply fault names to an RTU frame (in order)."""
    out = bytes(frame)
    for fault in faults:
        if not isinstance(fault, str):
            raise ScenarioError("Fault names must be strings")
        if fault in ("crc_swap", "crc_high_first"):
            if len(out) < 4:
                raise ScenarioError(f"Cannot apply {fault} to a {len(out)}-byte frame")
            out = out[:-2] + bytes((out[-1], out[-2]))
        elif fault == "wrong_crc_init":
            if len(out) < 4:
                raise ScenarioError("Cannot apply wrong_crc_init to a frame shorter than 4 bytes")
            out = out[:-2] + crc_bytes(crc16(out[:-2], init=0x0000))
        elif fault.startswith("flip_bit:"):
            try:
                bit = int(fault.split(":", 1)[1])
            except ValueError as exc:
                raise ScenarioError(f"Invalid flip_bit fault {fault!r}") from exc
            if not (0 <= bit < len(out) * 8):
                raise ScenarioError(f"flip_bit:{bit} is outside a {len(out)}-byte frame")
            buf = bytearray(out)
            buf[bit // 8] ^= 1 << (bit % 8)
            out = bytes(buf)
        elif fault.startswith("truncate:"):
            try:
                n = int(fault.split(":", 1)[1])
            except ValueError as exc:
                raise ScenarioError(f"Invalid truncate fault {fault!r}") from exc
            if n < 0 or n >= len(out):
                raise ScenarioError(f"truncate:{n} leaves nothing of a {len(out)}-byte frame")
            out = out[:-n]
        else:
            raise ScenarioError(f"Unknown fault {fault!r}")
    return out


def _read_step(step: dict, scenario_unit: int, where: str) -> tuple[list[bytes], str | None]:
    unit = _int(step.get("unit", scenario_unit), f"{where}.unit", 0, 255)
    func = _int(step.get("function", 3), f"{where}.function", 1, 4)
    address = _int(step.get("address"), f"{where}.address", 0, 0xFFFF)
    quantity = _int(step.get("quantity"), f"{where}.quantity", 0, 0xFFFF)
    req_body = address.to_bytes(2, "big") + quantity.to_bytes(2, "big")
    request = _rtu(unit, func, req_body)

    limit = QUANTITY_LIMITS[func]
    if quantity == 0 or quantity > limit:
        # The device answers with an exception: Illegal Data Value (03).
        response = _rtu(unit, func | 0x80, bytes([3]))
    elif func in (3, 4):
        values = step.get("values")
        if values is None:
            values = [0] * quantity
        if not isinstance(values, list) or len(values) != quantity:
            raise ScenarioError(f"{where}.values must list exactly {quantity} register values")
        data = bytearray()
        for v in values:
            _int(v, f"{where}.values[]", -32768, 65535)
            data += (v & 0xFFFF).to_bytes(2, "big")
        response = _rtu(unit, func, bytes([len(data)]) + bytes(data))
    else:  # coils / discrete inputs
        values = step.get("values")
        if values is None:
            values = [0] * quantity
        if not isinstance(values, list) or len(values) != quantity:
            raise ScenarioError(f"{where}.values must list exactly {quantity} coil states")
        packed = bytearray((quantity + 7) // 8)
        for i, v in enumerate(values):
            if v not in (0, 1):
                raise ScenarioError(f"{where}.values[] must be 0 or 1 for coils")
            if v:
                packed[i // 8] |= 1 << (i % 8)
        response = _rtu(unit, func, bytes([len(packed)]) + bytes(packed))

    faults = step.get("faults") or {}
    request = apply_faults(request, faults.get("request", []))
    response = apply_faults(response, faults.get("response", []))
    return [request, response], step.get("expect")


def _write_single_step(step: dict, scenario_unit: int, where: str) -> tuple[list[bytes], str | None]:
    unit = _int(step.get("unit", scenario_unit), f"{where}.unit", 0, 255)
    func = _int(step.get("function", 6), f"{where}.function", 5, 6)
    address = _int(step.get("address"), f"{where}.address", 0, 0xFFFF)
    value = _int(step.get("value"), f"{where}.value", 0, 0xFFFF)
    body = address.to_bytes(2, "big") + value.to_bytes(2, "big")
    request = _rtu(unit, func, body)
    response = request  # a write-single reply echoes the request
    faults = step.get("faults") or {}
    request = apply_faults(request, faults.get("request", []))
    response = apply_faults(response, faults.get("response", []))
    return [request, response], step.get("expect")


def _write_multiple_step(step: dict, scenario_unit: int, where: str) -> tuple[list[bytes], str | None]:
    unit = _int(step.get("unit", scenario_unit), f"{where}.unit", 0, 255)
    func = _int(step.get("function", 16), f"{where}.function", 15, 16)
    address = _int(step.get("address"), f"{where}.address", 0, 0xFFFF)
    values = step.get("values")
    if not isinstance(values, list) or not values:
        raise ScenarioError(f"{where}.values must be a non-empty list")
    quantity = len(values)
    if func == 16:
        data = bytearray()
        for v in values:
            _int(v, f"{where}.values[]", -32768, 65535)
            data += (v & 0xFFFF).to_bytes(2, "big")
    else:
        data = bytearray((quantity + 7) // 8)
        for i, v in enumerate(values):
            if v not in (0, 1):
                raise ScenarioError(f"{where}.values[] must be 0 or 1 for coils")
            if v:
                data[i // 8] |= 1 << (i % 8)
    body = (
        address.to_bytes(2, "big")
        + quantity.to_bytes(2, "big")
        + bytes([len(data)])
        + bytes(data)
    )
    request = _rtu(unit, func, body)
    response = _rtu(unit, func, address.to_bytes(2, "big") + quantity.to_bytes(2, "big"))
    faults = step.get("faults") or {}
    request = apply_faults(request, faults.get("request", []))
    response = apply_faults(response, faults.get("response", []))
    return [request, response], step.get("expect")


def _raw_step(step: dict, where: str) -> tuple[list[bytes], str | None]:
    hex_text = step.get("bytes_hex")
    if not isinstance(hex_text, str):
        raise ScenarioError(f"{where}.bytes_hex must be a hex string")
    try:
        frame = bytes.fromhex(hex_text.replace(" ", ""))
    except ValueError as exc:
        raise ScenarioError(f"{where}.bytes_hex is not valid hex") from exc
    faults = step.get("faults") or {}
    frame = apply_faults(frame, faults.get("request", []))
    frames = [frame]
    reply_hex = step.get("reply_hex")
    if reply_hex is not None:
        if not isinstance(reply_hex, str):
            raise ScenarioError(f"{where}.reply_hex must be a hex string")
        try:
            reply = bytes.fromhex(reply_hex.replace(" ", ""))
        except ValueError as exc:
            raise ScenarioError(f"{where}.reply_hex is not valid hex") from exc
        frames.append(apply_faults(reply, faults.get("response", [])))
    return frames, step.get("expect")


def _clock(ms: float) -> str:
    total = max(0.0, ms)
    hours = int(total // 3600000)
    total -= hours * 3600000
    minutes = int(total // 60000)
    total -= minutes * 60000
    seconds = total / 1000.0
    return f"[{hours:02d}:{minutes:02d}:{seconds:06.3f}]"


def play_scenario(obj: dict) -> ReplayResult:
    if not isinstance(obj, dict):
        raise ScenarioError("Scenario must be a JSON object")
    if str(obj.get("schema_version")) != "1":
        raise ScenarioError("Scenario schema_version must be \"1\"")
    name = obj.get("name", "scenario")
    if not isinstance(name, str):
        raise ScenarioError("Scenario name must be a string")
    baud = _int(obj.get("baud", 9600), "baud", 1, 1_000_000)
    gap = obj.get("gap_ms", 5.0)
    if not isinstance(gap, (int, float)) or isinstance(gap, bool) or not math.isfinite(gap) or gap < 0:
        raise ScenarioError("gap_ms must be a non-negative number")
    gap_ms = float(gap)
    scenario_unit = _int(obj.get("unit", 1), "unit", 0, 247)
    steps = obj.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ScenarioError("Scenario must contain a non-empty 'steps' array")

    outputs: list[StepOutput] = []
    for i, step in enumerate(steps):
        where = f"steps[{i}]"
        if not isinstance(step, dict):
            raise ScenarioError(f"{where} must be an object")
        op = step.get("op")
        if op == "read":
            frames, expect = _read_step(step, scenario_unit, where)
        elif op == "write_single":
            frames, expect = _write_single_step(step, scenario_unit, where)
        elif op == "write_multiple":
            frames, expect = _write_multiple_step(step, scenario_unit, where)
        elif op == "raw":
            frames, expect = _raw_step(step, where)
        else:
            raise ScenarioError(f"{where}.op {op!r} is unknown")
        if expect not in (None, "ok", "error"):
            raise ScenarioError(f"{where}.expect must be 'ok' or 'error'")
        outputs.append(StepOutput(step=i, op=str(op), frames=frames, expect=expect))

    # Format timestamps: inter-frame gap measured from the end of the previous frame.
    char_ms = char_time_ms(baud)
    lines: list[str] = []
    cursor = 0.0
    codec = get_codec("rtu")
    for out in outputs:
        for raw in out.frames:
            lines.append(f"{_clock(cursor)} {raw.hex(' ').upper()}")
            cursor += len(raw) * char_ms + gap_ms

    result = ReplayResult(
        name=name, baud=baud, gap_ms=gap_ms, capture_text="\n".join(lines) + "\n", steps=outputs
    )

    # Evaluate step-level assertions against the single-frame parser.
    from ..codec.base import RawSlice

    for out in outputs:
        if out.expect is None:
            continue
        verdicts = [codec.parse(RawSlice(0, raw), 0) for raw in out.frames]
        codes = [f.code for f in verdicts]
        has_error = any(f.verdict == "error" for f in verdicts)
        if out.expect == "error" and not has_error:
            result.assertion_failures.append(
                f"step {out.step}: expected an error finding, got {codes}"
            )
        if out.expect == "ok" and has_error:
            result.assertion_failures.append(
                f"step {out.step}: expected ok, got {codes}"
            )
    return result


def load_scenario_file(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError as exc:
        raise ScenarioError(f"Scenario file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ScenarioError(f"Scenario is not valid JSON: {exc.msg} (line {exc.lineno})") from exc
    except OSError as exc:
        raise ScenarioError(f"Cannot read scenario {path}: {exc}") from exc
