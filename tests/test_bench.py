"""Replay bench: scenario player, fault injector and the committed demo."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from framewright.bench import ScenarioError, apply_faults, play_scenario
from framewright.diagnostics.engine import analyse
from framewright.integrity import crc16
from tests import oracle as O

REPO = Path(__file__).resolve().parents[1]
DEMO_SCENARIO = REPO / "demo" / "plant_demo.json"
DEMO_CAPTURE = REPO / "demo" / "plant_demo.hex"
DEMO_MAP = REPO / "demo" / "plant_map.json"


def scenario_obj():
    return json.loads(DEMO_SCENARIO.read_text(encoding="utf-8"))


def test_apply_faults_crc_swap_and_flip_and_truncate():
    frame = O.H(O.PUBLISHED["read2"])
    assert apply_faults(frame, []) == frame
    swapped = apply_faults(frame, ["crc_swap"])
    assert swapped[-2:] == frame[-2:][::-1]
    assert crc16(swapped[:-2]) != (swapped[-2] | (swapped[-1] << 8))
    flipped = apply_faults(frame, ["flip_bit:0"])
    assert flipped[0] ^ frame[0] == 0x01
    trunc = apply_faults(frame, ["truncate:1"])
    assert trunc == frame[:-1]
    wrong_init = apply_faults(frame, ["wrong_crc_init"])
    assert wrong_init != frame
    with pytest.raises(ScenarioError):
        apply_faults(frame, ["nonsense"])


def test_demo_scenario_plays_and_writes_committed_capture():
    result = play_scenario(scenario_obj())
    assert result.assertion_failures == []
    assert result.total_frames == 18
    assert result.capture_text == DEMO_CAPTURE.read_text(encoding="utf-8")


def test_demo_capture_report_matches_expected_verdicts():
    cap = DEMO_CAPTURE.read_text(encoding="utf-8")
    from framewright.capture import parse_capture_bytes

    parsed = parse_capture_bytes(cap.encode("utf-8"))
    frames = list(analyse(parsed.data, content_format="rtu", timestamps=parsed.timestamps, baud=9600))
    codes = [f.code for f in frames]
    assert codes.count("OK") == 16
    assert codes.count("E_CRC") == 1
    assert codes.count("E_QUANTITY_OVER_LIMIT") == 1
    crc_frame = frames[codes.index("E_CRC")]
    assert "swap_crc_bytes" in crc_frame.hints
    # timing is clean at 9600 baud with a 5 ms inter-frame gap
    assert "W_TIMING_GAP" not in codes


def test_demo_map_capture_check_flags_out_of_range_value():
    from framewright.capture import parse_capture_bytes
    from framewright.decode import load_map_file

    regmap = load_map_file(str(DEMO_MAP))
    parsed = parse_capture_bytes(DEMO_CAPTURE.read_text(encoding="utf-8").encode("utf-8"))
    frames = list(analyse(parsed.data, content_format="rtu", regmap=regmap))
    range_frames = [f for f in frames if f.code == "E_VALUE_RANGE"]
    assert len(range_frames) == 1
    assert "999.9" in range_frames[0].message
    decoded_ok = frames[1].decoded
    assert decoded_ok[0]["address"] == 40001 and decoded_ok[0]["value"] == 23.1
    assert decoded_ok[1]["address"] == 40002 and decoded_ok[1]["value"] == 655


def test_invalid_scenario_rejected():
    bad = copy.deepcopy(scenario_obj())
    bad["steps"][0]["op"] = "teleport"
    with pytest.raises(ScenarioError):
        play_scenario(bad)
    bad2 = copy.deepcopy(scenario_obj())
    bad2["schema_version"] = "99"
    with pytest.raises(ScenarioError):
        play_scenario(bad2)


def test_scenario_assertion_failure_reported():
    bad = copy.deepcopy(scenario_obj())
    bad["steps"] = [{"op": "read", "unit": 1, "function": 3, "address": 0, "quantity": 2,
                     "values": [1, 2], "expect": "error"}]
    result = play_scenario(bad)
    assert result.assertion_failures, "a clean exchange must fail an 'error' expectation"
