"""Shared PDU semantics for every codec (RTU, ASCII, TCP).

The function-level rules are identical in all three encodings: only the byte
framing around the PDU differs.  Keeping the semantics here is what makes a
bug in TCP unable to reach the RTU diagnostic engine (DESIGN_SPEC §3.2).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..diagnostics import RULES
from ..model import Field, Finding

SUPPORTED_FUNCTIONS: frozenset[int] = frozenset({1, 2, 3, 4, 5, 6, 15, 16})
# Valid Modbus function codes that are documented as out of scope (DESIGN_SPEC §2.5).
OUT_OF_SCOPE_FUNCTIONS: frozenset[int] = frozenset(
    {7, 8, 11, 12, 17, 20, 21, 22, 23, 24, 43}
)
READ_FUNCTIONS: frozenset[int] = frozenset({1, 2, 3, 4})
REGISTER_READ_FUNCTIONS: frozenset[int] = frozenset({3, 4})

FUNCTION_NAMES: dict[int, str] = {
    1: "Read Coils",
    2: "Read Discrete Inputs",
    3: "Read Holding Registers",
    4: "Read Input Registers",
    5: "Write Single Coil",
    6: "Write Single Register",
    7: "Read Exception Status",
    8: "Diagnostics",
    11: "Get Comm Event Counter",
    12: "Get Comm Event Log",
    15: "Write Multiple Coils",
    16: "Write Multiple Registers",
    17: "Report Server ID",
    20: "Read File Record",
    21: "Write File Record",
    22: "Mask Write Register",
    23: "Read/Write Multiple Registers",
    24: "Read FIFO Queue",
    43: "Encapsulated Interface Transport",
}

# Highest legal quantity per function (Modbus Application Protocol V1.1b3 §6).
QUANTITY_LIMITS: dict[int, int] = {
    1: 2000,
    2: 2000,
    3: 125,
    4: 125,
    15: 1968,
    16: 123,
}

EXCEPTION_CODES: dict[int, str] = {
    1: "Illegal Function",
    2: "Illegal Data Address",
    3: "Illegal Data Value",
    4: "Server Device Failure",
    5: "Acknowledge",
    6: "Server Device Busy",
    8: "Memory Parity Error",
    10: "Gateway Path Unavailable",
    11: "Gateway Target Device Failed to Respond",
}


@dataclass
class PDUResult:
    fields: list[Field] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    kind: str = "request"
    address: int | None = None
    quantity: int | None = None
    byte_count: int | None = None
    values: bytes | None = None
    exception_code: int | None = None


def function_name(func: int) -> str:
    base = func & 0x7F
    if func & 0x80:
        return f"Exception for {FUNCTION_NAMES.get(base, f'0x{base:02X}')}"
    return FUNCTION_NAMES.get(func, f"0x{func:02X}")


def unit_findings(frame, unit: int, start: int, width: int, *, tcp: bool = False) -> None:
    """Addressing rules shared by all three codecs (DESIGN_SPEC §5.2)."""
    if unit > 247:
        frame.findings.append(
            Finding(
                code="E_UNIT_RANGE",
                message=f"Unit id {unit} is outside the addressable range 0-247",
                field="unit",
                start=start,
                end=start + width,
                rule=RULES["E_UNIT_RANGE"],
            )
        )
    if unit == 0:
        if tcp:
            frame.findings.append(
                Finding(
                    code="W_UNIT_ZERO_TCP",
                    message="Unit id 0 in a TCP frame: gateway unit zero flagged, not fatal",
                    field="unit",
                    start=start,
                    end=start + width,
                    rule=RULES["W_UNIT_ZERO_TCP"],
                )
            )
        elif frame.kind in ("response", "exception"):
            frame.findings.append(
                Finding(
                    code="E_UNIT_BROADCAST_RESPONSE",
                    message="A slave must not answer a broadcast (unit id 0)",
                    field="unit",
                    start=start,
                    end=start + width,
                    rule=RULES["E_UNIT_BROADCAST_RESPONSE"],
                )
            )
        else:
            frame.findings.append(
                Finding(
                    code="W_UNIT_BROADCAST",
                    message="Broadcast request (unit id 0): accepted, no response expected",
                    field="unit",
                    start=start,
                    end=start + width,
                    rule=RULES["W_UNIT_BROADCAST"],
                )
            )


def _finding(
    code: str,
    message: str,
    *,
    field_name: str | None = None,
    start: int | None = None,
    end: int | None = None,
    hints: list[str] | None = None,
) -> Finding:
    return Finding(
        code=code,
        message=message,
        field=field_name,
        start=start,
        end=end,
        rule=RULES.get(code, ""),
        hints=list(hints) if hints else [],
    )


def parse_pdu(
    func: int,
    body: bytes,
    *,
    func_start: int,
    func_width: int,
    body_start: int,
    body_step: int,
    kind_hint: str | None = None,
    expected_response: bool = False,
) -> PDUResult:
    """Parse the PDU (function code plus body bytes) of one frame.

    ``body`` excludes the function code and any integrity bytes (CRC/LRC).
    ``body_step`` is the number of capture bytes each decoded PDU byte occupies
    (1 for RTU/TCP, 2 for the hexadecimal text of an ASCII frame).
    """
    result = PDUResult()

    def off(i: int) -> int:
        return body_start + i * body_step

    def fld(name: str, i: int, nbytes: int, value, display: str | None = None) -> Field:
        f = Field(name=name, start=off(i), length=nbytes * body_step, value=value, display=display)
        result.fields.append(f)
        return f

    func_display = f"0x{func:02X} ({function_name(func)})"
    result.fields.append(
        Field(name="function", start=func_start, length=func_width, value=func, display=func_display)
    )

    def add(code: str, message: str, field_name: str | None = None, i: int | None = None,
            nbytes: int = 1, hints: list[str] | None = None, abs_start: int | None = None,
            abs_end: int | None = None) -> Finding:
        if abs_start is None and i is not None:
            abs_start = off(i)
            abs_end = abs_start + nbytes * body_step
        f = _finding(code, message, field_name=field_name, start=abs_start, end=abs_end, hints=hints)
        result.findings.append(f)
        return f

    fn = len(body)

    # ------------------------------------------------------------------
    # Exception responses: function code with the high bit set.
    # ------------------------------------------------------------------
    if func & 0x80:
        result.kind = "exception"
        base = func & 0x7F
        if base == 0:
            add(
                "E_FUNC_RESERVED",
                "Function code 0x80 is reserved: the exception flag on function 0 is not a valid code",
                field_name="function",
                abs_start=func_start,
                abs_end=func_start + func_width,
            )
            # Still describe the payload if any.
            if fn >= 1:
                fld("exception_code", 0, 1, body[0], f"0x{body[0]:02X}")
                result.exception_code = body[0]
            if fn > 1:
                add("E_EXCEPTION_PAYLOAD", f"Exception PDU carries {1 + fn} bytes; the specification defines 2",
                    field_name="data", i=1, nbytes=fn - 1)
            return result

        if base not in SUPPORTED_FUNCTIONS and base not in OUT_OF_SCOPE_FUNCTIONS:
            add(
                "E_FUNC_UNKNOWN",
                f"Exception response for unknown function code 0x{base:02X}",
                field_name="function",
                abs_start=func_start,
                abs_end=func_start + func_width,
            )
        if fn < 1:
            add("E_TRUNCATED_PDU", "Exception response has no exception code byte",
                field_name="exception_code", abs_start=off(0) if fn else func_start + func_width,
                abs_end=off(0) if fn else func_start + func_width)
            return result
        code = body[0]
        result.exception_code = code
        fld("exception_code", 0, 1, code, f"0x{code:02X} ({EXCEPTION_CODES.get(code, 'undefined')})")
        if code not in EXCEPTION_CODES:
            add(
                "E_EXCEPTION_CODE_UNKNOWN",
                f"Exception code 0x{code:02X} is outside the defined set",
                field_name="exception_code",
                i=0,
                nbytes=1,
            )
        if fn > 1:
            add(
                "E_EXCEPTION_PAYLOAD",
                f"Exception PDU carries {1 + fn} bytes; the specification defines 2",
                field_name="data",
                i=1,
                nbytes=fn - 1,
            )
        return result

    # ------------------------------------------------------------------
    # Function code classification (no exception flag).
    # ------------------------------------------------------------------
    result.kind = "request"
    if func == 0:
        add(
            "E_FUNC_RESERVED",
            "Function code 0x00 is reserved by the specification",
            field_name="function",
            abs_start=func_start,
            abs_end=func_start + func_width,
        )
        return result
    if func in OUT_OF_SCOPE_FUNCTIONS:
        add(
            "E_FUNC_UNSUPPORTED",
            f"Function 0x{func:02X} ({FUNCTION_NAMES.get(func, 'undefined')}) is a valid Modbus function "
            "documented as out of scope",
            field_name="function",
            abs_start=func_start,
            abs_end=func_start + func_width,
        )
        if fn >= 4:
            fld("data", 0, fn, body.hex(" "))
        return result
    if func not in SUPPORTED_FUNCTIONS:
        add(
            "E_FUNC_UNKNOWN",
            f"Function code 0x{func:02X} is not a defined Modbus function",
            field_name="function",
            abs_start=func_start,
            abs_end=func_start + func_width,
        )
        if fn >= 1:
            fld("data", 0, fn, body.hex(" "))
        return result

    # ------------------------------------------------------------------
    # Functions 01-04: read coils / discrete inputs / holding / input regs
    # ------------------------------------------------------------------
    if func in READ_FUNCTIONS:
        response_shaped = fn >= 1 and 1 <= body[0] <= 250 and fn == 1 + body[0]
        request_shaped = fn == 4
        if kind_hint in ("request", "response"):
            kind = kind_hint
        elif response_shaped and request_shaped:
            # Both readings fit the bytes (byte_count == 3 makes a 4-byte body).
            # Pairing resolves the ambiguity: after a request to this unit and
            # function it is a response, otherwise a request.
            kind = "response" if expected_response else "request"
        elif response_shaped:
            kind = "response"
        else:
            kind = "request"
        result.kind = kind
        if kind == "request":
            if fn < 4:
                add("E_TRUNCATED_PDU",
                    f"Read request PDU needs 4 body bytes (address, quantity); {fn} present",
                    field_name="data", abs_start=off(0) if fn else func_start + func_width,
                    abs_end=off(fn) if fn else func_start + func_width)
                return result
            addr = int.from_bytes(body[0:2], "big")
            qty = int.from_bytes(body[2:4], "big")
            result.address = addr
            result.quantity = qty
            fld("address", 0, 2, addr, f"0x{addr:04X} ({addr})")
            fld("quantity", 2, 2, qty, f"0x{qty:04X} ({qty})")
            if fn > 4:
                add("E_TRAILING_BYTES",
                    f"Read request carries {fn - 4} unexpected bytes beyond its fixed length",
                    field_name="data", i=4, nbytes=fn - 4)
            if qty == 0:
                add("E_QUANTITY_ZERO", "Quantity field is zero", field_name="quantity", i=2, nbytes=2)
            elif qty > QUANTITY_LIMITS[func]:
                add("E_QUANTITY_OVER_LIMIT",
                    f"Quantity {qty} exceeds the {QUANTITY_LIMITS[func]}-item limit for function "
                    f"0x{func:02X}",
                    field_name="quantity", i=2, nbytes=2, hints=["quantity_exceeds_function_limit"])
            return result
        # Response: byte count + data
        if fn < 1:
            add("E_TRUNCATED_PDU", "Read response has no byte-count field",
                field_name="byte_count", abs_start=func_start + func_width,
                abs_end=func_start + func_width)
            return result
        bc = body[0]
        result.byte_count = bc
        fld("byte_count", 0, 1, bc, f"0x{bc:02X} ({bc})")
        data_len = fn - 1
        if bc > data_len:
            add("E_TRUNCATED_PDU",
                f"Response declares {bc} data bytes but only {data_len} are present",
                field_name="byte_count", i=0, nbytes=1)
            result.values = bytes(body[1:])
            return result
        if bc < data_len:
            add("E_BYTE_COUNT_MISMATCH",
                f"Response declares {bc} data bytes but carries {data_len}",
                field_name="byte_count", i=0, nbytes=1)
        result.values = bytes(body[1:1 + bc])
        fld("data", 1, min(bc, data_len), result.values.hex(" "))
        return result

    # ------------------------------------------------------------------
    # Functions 05 / 06: write single coil / register (fixed 4-byte body)
    # ------------------------------------------------------------------
    if func in (5, 6):
        if kind_hint in ("request", "response"):
            kind = kind_hint
        elif expected_response:
            kind = "response"
        else:
            kind = "request"
        result.kind = kind
        if fn < 4:
            add("E_TRUNCATED_PDU",
                f"Write-single PDU needs 4 body bytes (address, value); {fn} present",
                field_name="data", abs_start=off(0) if fn else func_start + func_width,
                abs_end=off(fn) if fn else func_start + func_width)
            return result
        addr = int.from_bytes(body[0:2], "big")
        value = int.from_bytes(body[2:4], "big")
        result.address = addr
        fld("address", 0, 2, addr, f"0x{addr:04X} ({addr})")
        fld("value", 2, 2, value, f"0x{value:04X}")
        if fn > 4:
            add("E_TRAILING_BYTES",
                f"Write-single frame carries {fn - 4} unexpected bytes beyond its fixed length",
                field_name="data", i=4, nbytes=fn - 4)
        return result

    # ------------------------------------------------------------------
    # Functions 15 / 16: write multiple coils / registers
    # ------------------------------------------------------------------
    # (only 15 and 16 remain among SUPPORTED_FUNCTIONS)
    if kind_hint in ("request", "response"):
        kind = kind_hint
    elif fn == 4:
        kind = "response"
    else:
        kind = "request"
    result.kind = kind
    if kind == "response":
        if fn < 4:
            add("E_TRUNCATED_PDU",
                f"Write-multiple response needs 4 body bytes (address, quantity); {fn} present",
                field_name="data", abs_start=off(0) if fn else func_start + func_width,
                abs_end=off(fn) if fn else func_start + func_width)
            return result
        addr = int.from_bytes(body[0:2], "big")
        qty = int.from_bytes(body[2:4], "big")
        result.address = addr
        result.quantity = qty
        fld("address", 0, 2, addr, f"0x{addr:04X} ({addr})")
        fld("quantity", 2, 2, qty, f"0x{qty:04X} ({qty})")
        if fn > 4:
            add("E_TRAILING_BYTES",
                f"Write-multiple response carries {fn - 4} unexpected bytes beyond its fixed length",
                field_name="data", i=4, nbytes=fn - 4)
        return result

    if fn < 5:
        add("E_TRUNCATED_PDU",
            f"Write-multiple request needs at least 5 body bytes; {fn} present",
            field_name="data", abs_start=off(0) if fn else func_start + func_width,
            abs_end=off(fn) if fn else func_start + func_width)
        return result
    addr = int.from_bytes(body[0:2], "big")
    qty = int.from_bytes(body[2:4], "big")
    bc = body[4]
    result.address = addr
    result.quantity = qty
    result.byte_count = bc
    fld("address", 0, 2, addr, f"0x{addr:04X} ({addr})")
    fld("quantity", 2, 2, qty, f"0x{qty:04X} ({qty})")
    fld("byte_count", 4, 1, bc, f"0x{bc:02X} ({bc})")
    data_len = fn - 5
    result.values = bytes(body[5:5 + min(bc, data_len)])
    fld("data", 5, min(bc, data_len), result.values.hex(" "))

    if qty == 0:
        add("E_QUANTITY_ZERO", "Quantity field is zero", field_name="quantity", i=2, nbytes=2)
    elif qty > QUANTITY_LIMITS[func]:
        add("E_QUANTITY_OVER_LIMIT",
            f"Quantity {qty} exceeds the {QUANTITY_LIMITS[func]}-item limit for function 0x{func:02X}",
            field_name="quantity", i=2, nbytes=2, hints=["quantity_exceeds_function_limit"])
    else:
        expected_bc = (qty + 7) // 8 if func == 15 else qty * 2
        if bc != expected_bc:
            add("E_BYTE_COUNT_MISMATCH",
                f"Byte count {bc} disagrees with quantity {qty} (expected {expected_bc})",
                field_name="byte_count", i=4, nbytes=1)
    if bc > data_len:
        add("E_TRUNCATED_PDU",
            f"Request declares {bc} data bytes but only {data_len} are present",
            field_name="byte_count", i=4, nbytes=1)
    elif bc < data_len:
        add("E_BYTE_COUNT_MISMATCH",
            f"Request declares {bc} data bytes but carries {data_len}",
            field_name="byte_count", i=4, nbytes=1)
    return result
