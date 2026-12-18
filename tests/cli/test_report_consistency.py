"""Cross-format consistency: JSON and Markdown numbers must always agree."""
from __future__ import annotations

import io
import re

from framewright.capture import parse_capture_bytes
from framewright.diagnostics.engine import analyse, summarize_frames, timing_info
from framewright.model import CaptureInfo
from framewright.report import render_markdown, stream_json
from tests import oracle as O

REQ = O.H(O.PUBLISHED["read2"])
RESP = O.H(O.PUBLISHED["response2"])
BAD = bytes.fromhex("01 03 00 00 00 02 C4 0A")
QTY_ZERO = O.H(O.PUBLISHED["quantity_zero"])
WRITE = O.rtu(0, 0x06, bytes.fromhex("00 0A 00 01"))  # broadcast warning
MIXED = REQ + RESP + BAD + QTY_ZERO + WRITE


def build(data: bytes):
    frames = list(analyse(data, content_format="rtu"))
    summary = summarize_frames(analyse(data, content_format="rtu"), timing_info(False, None))
    info = CaptureInfo(name="mixed.hex", format="rtu", bytes=len(data), frames=len(frames))
    out = io.StringIO()
    stream_json(out, info, summary, lambda: analyse(data, content_format="rtu"))
    return frames, summary, info, out.getvalue(), render_markdown(info, summary, frames)


def test_json_and_markdown_report_numbers_agree():
    import json

    frames, summary, info, json_text, md_text = build(MIXED)
    report = json.loads(json_text)
    s = report["summary"]
    assert f"- Frames: {s['accepted'] + s['warnings'] + s['errors']}" in md_text
    assert f"- Accepted: {s['accepted']}" in md_text
    assert f"- Warnings: {s['warnings']}" in md_text
    assert f"- Errors: {s['errors']}" in md_text
    assert s == summary.to_dict()

    # Every histogram row in Markdown matches the JSON by_code map.
    for code, count in s["by_code"].items():
        assert f"| {code} | {count} |" in md_text

    # Every frame row in Markdown matches the JSON frame list.
    frames_section = md_text.split("## Frames", 1)[1].split("## Error histogram", 1)[0]
    data_rows = [
        line for line in frames_section.splitlines() if re.match(r"^\| \d+ \|", line)
    ]
    assert len(data_rows) == len(report["frames"])
    for row, frame in zip(data_rows, report["frames"]):
        cells = [c.strip() for c in row.strip("|").split("|")]
        assert int(cells[0]) == frame["index"]
        assert int(cells[1]) == frame["offset"]
        assert int(cells[2]) == frame["length"]
        assert cells[6] == frame["verdict"]
        assert cells[7] == frame["code"]

    # Per-unit table numbers match by_unit.
    for unit, stats in s["by_unit"].items():
        assert f"| {unit} | {stats['frames']} | {stats['ok']} | {stats['warnings']} | {stats['errors']} |" in md_text


def test_timing_section_reports_skipped_checks():
    _, _, _, report_text, md_text = build(MIXED)
    import json

    timing = json.loads(report_text)["summary"]["timing"]
    assert timing["checked"] is False
    assert "- checked: no" in md_text
    assert timing["reason"] in md_text
