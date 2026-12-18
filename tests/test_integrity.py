"""Integrity — DESIGN_SPEC §7, cases C-01 to C-10."""
from __future__ import annotations

from framewright.diagnostics.engine import analyse
from tests import oracle as O


def run(data, fmt="rtu", **kw):
    return list(analyse(data, content_format=fmt, **kw))


def all_hints(frames):
    out = []
    for f in frames:
        out.extend(f.hints)
    return out


def test_C01_published_crc_vector_accepted():
    """C-01 normal | Published CRC vector 01 03 00 00 00 02 C4 0B -> accepted against spec vector."""
    # Hand-derived: CRC-16/MODBUS over 01 03 00 00 00 02 is 0x0BC4, low byte first: C4 0B.
    assert O.crc16(bytes.fromhex("01 03 00 00 00 02")) == 0x0BC4
    frames = run(O.H(O.PUBLISHED["read2"]))
    assert frames[0].code == "OK"
    crc_field = [f for f in frames[0].fields if f.name == "crc"][0]
    assert crc_field.value == "0x0BC4"


def test_C02_single_bit_flipped_in_data_field():
    """C-02 malformed | Single bit flipped in the data field -> E_CRC, no swap hypothesis."""
    frame = bytearray(O.H(O.PUBLISHED["read2"]))
    frame[5] ^= 0x01  # quantity low byte 0x02 -> 0x03
    frames = run(bytes(frame))
    assert frames[0].code == "E_CRC"
    assert "swap_crc_bytes" not in frames[0].hints
    assert "crc_scope_excludes_address" not in frames[0].hints


def test_C03_crc_transmitted_high_byte_first():
    """C-03 ambiguous | CRC bytes transmitted high byte first -> E_CRC plus swap hypothesis."""
    frame = bytearray(O.H(O.PUBLISHED["read2"]))
    frame[-2], frame[-1] = frame[-1], frame[-2]  # C4 0B -> 0B C4
    frames = run(bytes(frame))
    assert frames[0].code == "E_CRC"
    assert "swap_crc_bytes" in frames[0].hints


def test_C04_crc_computed_over_pdu_only():
    """C-04 malformed | CRC computed over the PDU only, address excluded -> E_CRC + scope hint."""
    frame = O.H(O.PUBLISHED["read2"])
    pdu = frame[1:-2]
    bad = frame[:1] + pdu + O.crc_bytes(O.crc16(pdu))
    assert bad != frame
    frames = run(bad)
    assert frames[0].code == "E_CRC"
    assert "crc_scope_excludes_address" in frames[0].hints


def test_C05_crc_computed_with_init_zero():
    """C-05 malformed | CRC computed with initial value 0x0000 -> E_CRC + init hint."""
    payload = bytes.fromhex("01 03 00 00 00 02")
    bad = payload + O.crc_bytes(O.crc16(payload, init=0x0000))
    frames = run(bad)
    assert frames[0].code == "E_CRC"
    assert "crc_init_should_be_ffff" in frames[0].hints


def test_C06_crc_word_order_reversed_on_response():
    """C-06 ambiguous | CRC word order reversed (9B F6 -> F6 9B) -> E_CRC plus swap hypothesis."""
    req = O.H(O.PUBLISHED["read2"])
    resp = bytearray(O.H(O.PUBLISHED["response2"]))
    resp[-2], resp[-1] = resp[-1], resp[-2]
    frames = run(req + bytes(resp))
    assert frames[0].code == "OK"
    assert frames[1].code == "E_CRC"
    assert "swap_crc_bytes" in frames[1].hints
    assert frames[1].length == 9  # whole 9-byte response blamed, not an 8-byte guess


def test_C07_function_zero_with_valid_crc_is_reserved():
    """C-07 malformed | Frame whose function code is 0x00, CRC valid -> E_FUNC_RESERVED."""
    frame = O.rtu(1, 0x00, b"\x00\x00")
    frames = run(frame)
    assert frames[0].code == "E_FUNC_RESERVED"
    assert frames[0].verdict == "error"


def test_C08_single_bit_flip_sweep_every_bit_of_16_byte_frame():
    """C-08 malformed | One flipped bit swept across every bit of a 16-byte frame -> all rejected."""
    # 16-byte frame: unit 01, function 07 (read exception status, unsupported but
    # CRC-valid) plus a 12-byte payload and CRC.  Verified below against the oracle.
    body = bytes(range(1, 13))
    frame = O.rtu(1, 0x07, body)
    assert len(frame) == 16
    assert run(frame)[0].code == "E_FUNC_UNSUPPORTED"  # clean frame is accepted at the integrity layer

    accepted_positions = []
    for bit in range(16 * 8):
        mutated = bytearray(frame)
        mutated[bit // 8] ^= 1 << (bit % 8)
        frames = run(bytes(mutated))
        if any(f.verdict != "error" for f in frames):
            accepted_positions.append(bit)
        elif not any(f.code == "E_CRC" for f in frames):
            accepted_positions.append(bit)
    assert accepted_positions == []


def test_C09_ascii_frame_with_one_character_altered():
    """C-09 malformed | ASCII frame with one character altered -> E_LRC."""
    good = O.ascii_frame(0x11, 0x03, bytes.fromhex("00 6B 00 03"))
    assert good == O.H(O.PUBLISHED["ascii_example"])
    bad = bytearray(good)
    bad[good.index(b"6")] = ord("7")  # 6B -> 7B
    frames = run(bytes(bad), fmt="ascii")
    assert frames[0].code == "E_LRC"
    assert frames[0].verdict == "error"


def test_C10_eight_zero_bytes_fail_crc_before_fields_are_trusted():
    """C-10 malformed | Eight zero bytes (gap artefact) -> E_CRC, no function diagnosis."""
    frames = run(b"\x00" * 8)
    assert frames[0].code == "E_CRC"
    assert "E_FUNC_RESERVED" not in [f.code for f in frames]
