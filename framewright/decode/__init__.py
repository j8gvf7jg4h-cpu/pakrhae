"""Register map loading, typed decoding, word order, scaling and range checks.

Map schema (DESIGN_SPEC §4.4), JSON::

    {"schema_version": "1",
     "units": [{"id": 1, "name": "Pump controller",
                "registers": [{"address": 40001, "type": "uint16", "scale": 0.1,
                               "unit": "degC", "min": -40, "max": 150, "note": "winding"}]}]}

Addresses are Modbus data-model addresses: 40001-49999 holding registers and
30001-39999 input registers.  ``"addressing": "zero_based"`` (optional, default
"modbus") instead reads every address as a raw protocol offset in the area
implied by the function code.

A map that fails its own schema is rejected before any frame is read
(E_MAP_INVALID, exit code 2).
"""
from __future__ import annotations

import json
import math
import struct
from dataclasses import dataclass, field
from typing import Any

from ..diagnostics import RULES
from ..model import Finding

TYPES_16 = ("uint16", "int16")
TYPES_32 = ("uint32", "int32", "float32")
ALL_TYPES = TYPES_16 + TYPES_32
WORD_ORDERS = ("ABCD", "CDAB", "BADC", "DCBA")

_SUBNORMAL_MAX = 1.1754943508222875e-38  # smallest normal float32 (2**-126)


class MapInvalidError(Exception):
    code = "E_MAP_INVALID"

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message

    def format(self) -> str:
        return f"{self.code}: {self.message}"


@dataclass(frozen=True)
class MapEntry:
    address: int  # Modbus data-model address (40001-style) or raw offset
    area: int  # 3 = input registers, 4 = holding registers
    offset: int  # zero-based register offset inside the area
    type: str
    word_order: str
    scale: float | int
    unit: str
    min: float | None
    max: float | None
    note: str

    @property
    def registers(self) -> int:
        return 2 if self.type in TYPES_32 else 1


@dataclass
class UnitMap:
    id: int
    name: str
    entries: dict[tuple[int, int], MapEntry] = field(default_factory=dict)


@dataclass
class RegisterMap:
    units: dict[int, UnitMap] = field(default_factory=dict)
    addressing: str = "modbus"


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def load_map_obj(obj: Any) -> RegisterMap:
    if not isinstance(obj, dict):
        raise MapInvalidError("Register map must be a JSON object")
    if str(obj.get("schema_version")) != "1":
        raise MapInvalidError("Register map schema_version must be \"1\"")
    addressing = obj.get("addressing", "modbus")
    if addressing not in ("modbus", "zero_based"):
        raise MapInvalidError("Register map 'addressing' must be \"modbus\" or \"zero_based\"")
    units_raw = obj.get("units")
    if not isinstance(units_raw, list):
        raise MapInvalidError("Register map must contain a 'units' array")

    regmap = RegisterMap(addressing=addressing)
    for ui, unit_raw in enumerate(units_raw):
        if not isinstance(unit_raw, dict):
            raise MapInvalidError(f"units[{ui}] must be an object")
        uid = unit_raw.get("id")
        if not isinstance(uid, int) or isinstance(uid, bool) or not (0 <= uid <= 247):
            raise MapInvalidError(f"units[{ui}].id must be an integer in 0-247")
        if uid in regmap.units:
            raise MapInvalidError(f"Duplicate unit id {uid} in register map")
        name = unit_raw.get("name", "")
        if not isinstance(name, str):
            raise MapInvalidError(f"units[{ui}].name must be a string")
        unit = UnitMap(id=uid, name=name)
        regs = unit_raw.get("registers", [])
        if not isinstance(regs, list):
            raise MapInvalidError(f"units[{ui}].registers must be an array")
        for ri, reg in enumerate(regs):
            where = f"units[{ui}].registers[{ri}]"
            if not isinstance(reg, dict):
                raise MapInvalidError(f"{where} must be an object")
            address = reg.get("address")
            if not isinstance(address, int) or isinstance(address, bool):
                raise MapInvalidError(f"{where}.address must be an integer")
            rtype = reg.get("type")
            if rtype not in ALL_TYPES:
                raise MapInvalidError(
                    f"{where}.type {rtype!r} is unknown; expected one of {', '.join(ALL_TYPES)}"
                )
            word_order = reg.get("word_order", "ABCD")
            if word_order not in WORD_ORDERS:
                raise MapInvalidError(f"{where}.word_order must be one of {', '.join(WORD_ORDERS)}")
            scale = reg.get("scale", 1)
            if not _is_number(scale):
                raise MapInvalidError(f"{where}.scale must be a finite number")
            if scale == 0:
                raise MapInvalidError(f"{where}.scale is zero; a zero scale is not a valid multiplier")
            unit_label = reg.get("unit", "")
            if not isinstance(unit_label, str):
                raise MapInvalidError(f"{where}.unit must be a string")
            vmin = reg.get("min")
            vmax = reg.get("max")
            if vmin is not None and not _is_number(vmin):
                raise MapInvalidError(f"{where}.min must be a finite number")
            if vmax is not None and not _is_number(vmax):
                raise MapInvalidError(f"{where}.max must be a finite number")
            if vmin is not None and vmax is not None and vmin > vmax:
                raise MapInvalidError(f"{where}.min ({vmin}) is greater than max ({vmax})")
            note = reg.get("note", "")
            if not isinstance(note, str):
                raise MapInvalidError(f"{where}.note must be a string")

            if addressing == "modbus":
                if 40001 <= address <= 49999:
                    area = 4
                    offset = address - 40001
                elif 30001 <= address <= 39999:
                    area = 3
                    offset = address - 30001
                else:
                    raise MapInvalidError(
                        f"{where}.address {address} is not a holding (4xxxx) or input (3xxxx) register address"
                    )
            else:
                area_field = reg.get("area", "holding")
                if area_field in ("holding", "4"):
                    area = 4
                elif area_field in ("input", "3"):
                    area = 3
                else:
                    raise MapInvalidError(f"{where}.area must be 'holding' or 'input'")
                offset = address
                if offset < 0 or offset > 65535:
                    raise MapInvalidError(f"{where}.address offset {offset} is outside 0-65535")
            if rtype in TYPES_32 and offset % 2 != 0:
                raise MapInvalidError(
                    f"{where}: 32-bit entry {rtype} at address {address} sits at an odd register "
                    f"offset ({offset}); a 32-bit value must start at an even offset"
                )
            key = (area, offset)
            if key in unit.entries:
                raise MapInvalidError(
                    f"Duplicate register address {address} in unit {uid}"
                )
            unit.entries[key] = MapEntry(
                address=address,
                area=area,
                offset=offset,
                type=rtype,
                word_order=word_order,
                scale=scale,
                unit=unit_label,
                min=vmin,
                max=vmax,
                note=note,
            )
        regmap.units[uid] = unit
    return regmap


def load_map_file(path: str) -> RegisterMap:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
    except FileNotFoundError as exc:
        raise MapInvalidError(f"Register map file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise MapInvalidError(f"Register map is not valid JSON: {exc.msg} (line {exc.lineno})") from exc
    except OSError as exc:
        raise MapInvalidError(f"Cannot read register map {path}: {exc}") from exc
    return load_map_obj(obj)


# ----------------------------------------------------------------------
# Decoding
# ----------------------------------------------------------------------
@dataclass
class DecodeOutcome:
    decoded: list[dict] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def _reorder_words(chunk: bytes, order: str) -> bytes:
    a, b, c, d = chunk
    if order == "ABCD":
        return bytes((a, b, c, d))
    if order == "CDAB":
        return bytes((c, d, a, b))
    if order == "BADC":
        return bytes((b, a, d, c))
    return bytes((d, c, b, a))  # DCBA


def _display_address(area: int, offset: int) -> int:
    return (40001 if area == 4 else 30001) + offset


def decode_response(
    regmap: RegisterMap,
    unit_id: int,
    function: int,
    start_address: int,
    quantity: int,
    values: bytes,
    *,
    data_start: int = 0,
    data_step: int = 1,
) -> DecodeOutcome:
    """Decode the register payload of a read response (functions 03 / 04)."""
    outcome = DecodeOutcome()
    if function not in (3, 4) or quantity <= 0:
        return outcome
    area = 4 if function == 3 else 3
    unit = regmap.units.get(unit_id)
    entries = unit.entries if unit is not None else {}

    off = start_address
    end = start_address + quantity
    while off < end:
        entry = entries.get((area, off))
        index = off - start_address
        if entry is not None:
            nregs = entry.registers
            if off + nregs > end:
                outcome.findings.append(
                    Finding(
                        code="E_MAP_UNKNOWN_REF",
                        message=(
                            f"No aligned register-map entry for address {_display_address(area, off)}: "
                            f"the {entry.type} value at {entry.address} needs {nregs} registers but the "
                            f"read range ends at {_display_address(area, end - 1)}"
                        ),
                        field="data",
                        start=data_start + index * 2 * data_step,
                        end=data_start + (index + nregs) * 2 * data_step,
                        rule=RULES["E_MAP_UNKNOWN_REF"],
                    )
                )
                off += 1
                continue
            byte_len = 2 * nregs
            chunk = values[index * 2:index * 2 + byte_len]
            if len(chunk) < byte_len:
                outcome.findings.append(
                    Finding(
                        code="E_MAP_UNKNOWN_REF",
                        message=f"Response data ends before register {_display_address(area, off)} could be decoded",
                        field="data",
                        start=data_start + index * 2 * data_step,
                        end=data_start + (index * 2 + len(chunk)) * data_step,
                        rule=RULES["E_MAP_UNKNOWN_REF"],
                    )
                )
                off += 1
                continue
            entry_dict, entry_findings = _decode_entry(
                entry, chunk, data_start + index * 2 * data_step, data_step
            )
            outcome.decoded.append(entry_dict)
            outcome.findings.extend(entry_findings)
            off += nregs
            continue

        # Not the start of an entry: is it the second half of a 32-bit one?
        prev = entries.get((area, off - 1)) if off > 0 else None
        if prev is not None and prev.registers == 2:
            message = (
                f"Address {_display_address(area, off)} is the second register of the 32-bit "
                f"{prev.type} at {_display_address(area, off - 1)}; there is no aligned entry for "
                "an odd-offset read"
            )
        else:
            message = f"No register-map entry for address {_display_address(area, off)}"
        outcome.findings.append(
            Finding(
                code="E_MAP_UNKNOWN_REF",
                message=message,
                field="data",
                start=data_start + index * 2 * data_step,
                end=data_start + (index + 1) * 2 * data_step,
                rule=RULES["E_MAP_UNKNOWN_REF"],
            )
        )
        off += 1
    return outcome


def _decode_entry(entry: MapEntry, chunk: bytes, start: int, step: int):
    findings: list[Finding] = []
    length = len(chunk) * step
    if entry.type in TYPES_16:
        raw_bits = int.from_bytes(chunk, "big")
        raw_hex = f"0x{raw_bits:04X}"
        if entry.type == "int16":
            raw_value: float | int = raw_bits - 0x10000 if raw_bits >= 0x8000 else raw_bits
        else:
            raw_value = raw_bits
    else:
        ordered = _reorder_words(chunk, entry.word_order)
        raw_bits = int.from_bytes(ordered, "big")
        raw_hex = f"0x{raw_bits:08X}"
        if entry.type == "uint32":
            raw_value = raw_bits
        elif entry.type == "int32":
            raw_value = raw_bits - 0x100000000 if raw_bits >= 0x80000000 else raw_bits
        else:  # float32
            raw_value = struct.unpack(">f", ordered)[0]

    if entry.type == "float32":
        value_f = float(raw_value)
        if not math.isfinite(value_f):
            findings.append(
                Finding(
                    code="E_VALUE_NOT_FINITE",
                    message=f"Decoded float32 at {entry.address} is {value_f} (not a finite measurement)",
                    field="value",
                    start=start,
                    end=start + length,
                    rule=RULES["E_VALUE_NOT_FINITE"],
                )
            )
            return (
                {
                    "address": entry.address,
                    "type": entry.type,
                    "raw": raw_hex,
                    "value": None,
                    "unit": entry.unit,
                    "scale": entry.scale,
                },
                findings,
            )
        if value_f != 0.0 and abs(value_f) < _SUBNORMAL_MAX:
            findings.append(
                Finding(
                    code="W_SUBNORMAL",
                    message=f"Decoded float32 at {entry.address} is subnormal ({value_f!r})",
                    field="value",
                    start=start,
                    end=start + length,
                    rule=RULES["W_SUBNORMAL"],
                )
            )

    if isinstance(raw_value, int) and isinstance(entry.scale, int):
        value: float | int = raw_value * entry.scale
    else:
        value = float(raw_value) * float(entry.scale)
        # Round floating noise (9999 * 0.1 -> 999.9000000000001) but keep
        # subnormal magnitudes intact (V-04 decodes 2**-149).
        if math.isfinite(value) and abs(value) >= 1e-9:
            value = round(value, 9)

    if math.isfinite(float(value)):
        if entry.min is not None and value < entry.min:
            findings.append(
                Finding(
                    code="E_VALUE_RANGE",
                    message=f"Value {value} at {entry.address} is below the map minimum {entry.min} {entry.unit}".rstrip(),
                    field="value",
                    start=start,
                    end=start + length,
                    rule=RULES["E_VALUE_RANGE"],
                )
            )
        elif entry.max is not None and value > entry.max:
            findings.append(
                Finding(
                    code="E_VALUE_RANGE",
                    message=f"Value {value} at {entry.address} is above the map maximum {entry.max} {entry.unit}".rstrip(),
                    field="value",
                    start=start,
                    end=start + length,
                    rule=RULES["E_VALUE_RANGE"],
                )
            )

    return (
        {
            "address": entry.address,
            "type": entry.type,
            "raw": raw_hex,
            "value": value,
            "unit": entry.unit,
            "scale": entry.scale,
        },
        findings,
    )
