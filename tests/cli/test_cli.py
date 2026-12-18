"""CLI contract — DESIGN_SPEC §7, cases R-01 to R-08."""
from __future__ import annotations

import json
import subprocess
import sys

from framewright.cli import main
from tests import oracle as O

REQ = O.H(O.PUBLISHED["read2"])
RESP = O.H(O.PUBLISHED["response2"])
BAD = bytes.fromhex("01 03 00 00 00 02 C4 0A")  # CRC of read2 with last byte altered
QTY_ZERO = O.H(O.PUBLISHED["quantity_zero"])
UNIT_BAD = O.read_request(unit=248)
MIXED = REQ + RESP + BAD + QTY_ZERO + UNIT_BAD


def write_hex(path, frames):
    path.write_text(O.hex_text(frames), encoding="utf-8")
    return str(path)


def test_R01_clean_capture_exit_zero(tmp_path, capsys):
    """R-01 normal | Clean capture, default command -> exit code 0."""
    path = write_hex(tmp_path / "clean.hex", [REQ, RESP])
    code = main(["parse", path])
    assert code == 0
    out = capsys.readouterr().out
    assert "#0 " in out and "verdict=ok" in out


def test_R02_capture_with_one_rejected_frame_exit_one(tmp_path, capsys):
    """R-02 malformed | Capture containing one rejected frame -> exit code 1."""
    path = write_hex(tmp_path / "bad.hex", [REQ, BAD])
    code = main(["parse", path])
    assert code == 1
    out = capsys.readouterr().out
    assert "E_CRC" in out


def test_R03_missing_subcommand_exit_two(capsys):
    """R-03 empty | Missing subcommand -> usage message, exit code 2."""
    assert main([]) == 2
    assert "usage" in capsys.readouterr().err.lower()


def test_R04_json_report_schema_and_key_order(tmp_path, capsys):
    """R-04 normal | JSON report for a mixed capture -> schema-valid, stable key order."""
    path = write_hex(tmp_path / "mixed.hex", [REQ, RESP, BAD, QTY_ZERO, UNIT_BAD])
    code = main(["report", path, "--format", "json"])
    assert code == 1
    text = capsys.readouterr().out
    report = json.loads(text)
    assert report["schema_version"] == "1"
    assert list(report.keys()) == ["schema_version", "capture", "summary", "frames"]
    assert report["capture"]["frames"] == 5
    assert report["capture"]["format"] == "rtu"
    assert report["summary"]["errors"] == 3
    assert report["summary"]["accepted"] == 2
    assert report["summary"]["by_code"]["E_CRC"] == 1
    frame = report["frames"][2]
    assert frame["code"] == "E_CRC"
    for key in ("index", "offset", "length", "unit", "function", "kind", "verdict", "code",
                "message", "evidence", "hints"):
        assert key in frame
    assert "field_offsets" in frame["evidence"] and "rule" in frame["evidence"]


def test_R05_markdown_report_has_histogram_and_per_unit_table(tmp_path, capsys):
    """R-05 normal | Markdown report for a mixed capture -> code histogram and per-unit table present."""
    path = write_hex(tmp_path / "mixed.hex", [REQ, RESP, BAD, QTY_ZERO, UNIT_BAD])
    code = main(["report", path, "--format", "md"])
    assert code == 1
    out = capsys.readouterr().out
    assert "# FrameWright report" in out
    assert "## Error histogram" in out and "| E_CRC | 1 |" in out
    assert "## Per-unit health" in out and "| 1 |" in out and "| 248 |" in out
    assert "- Frames: 5" in out and "- Accepted: 2" in out and "- Errors: 3" in out


def test_R06_quiet_mode_with_fail_fast_stops_at_first_error(tmp_path, capsys):
    """R-06 normal | Quiet mode with fail-fast -> stops at the first error, exit 1."""
    good_after = O.H(O.PUBLISHED["read1"])
    path = write_hex(tmp_path / "mixed.hex", [REQ, BAD, good_after])
    out_file = tmp_path / "lines.txt"
    code = main(["parse", path, "--quiet", "--fail-fast", "--out", str(out_file)])
    assert code == 1
    assert capsys.readouterr().out == ""
    lines = out_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2  # the clean frame, then the first error frame; the third frame is never reached
    assert "code=E_CRC" in lines[1]


def test_R07_report_written_to_output_path_stdout_summary_only(tmp_path, capsys):
    """R-07 normal | Report written to an output path -> file created, stdout stays summary-only."""
    path = write_hex(tmp_path / "mixed.hex", [REQ, RESP, BAD])
    out_path = tmp_path / "report.json"
    code = main(["report", path, "--format", "json", "--out", str(out_path)])
    assert code == 1
    assert out_path.exists()
    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert report["summary"]["errors"] == 1
    stdout = capsys.readouterr().out
    assert "Frames: 3" in stdout and "Wrote" in stdout
    assert "schema_version" not in stdout


def test_R08_two_runs_of_the_same_report_command_are_identical(tmp_path, capsys):
    """R-08 normal | Two runs of the same report command -> diff is empty."""
    path = write_hex(tmp_path / "mixed.hex", [REQ, RESP, BAD, QTY_ZERO])
    assert main(["report", path, "--format", "json"]) == 1
    first = capsys.readouterr().out
    assert main(["report", path, "--format", "json"]) == 1
    second = capsys.readouterr().out
    assert first == second


def test_R09_cli_entry_point_runs_as_module(tmp_path):
    """Extra: the real ``python -m framewright selftest`` entry point exits 0."""
    repo_root = __import__("pathlib").Path(__file__).resolve().parents[2]
    proc = subprocess.run(
        [sys.executable, "-m", "framewright", "selftest"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert "checks passed" in proc.stdout
