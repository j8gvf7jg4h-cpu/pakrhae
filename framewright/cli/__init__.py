"""Command-line interface: parse, check, report, explain, replay, selftest.

Exit-code policy (DESIGN_SPEC §4.1):
  0  success (all frames accepted / no error findings)
  1  at least one frame or response rejected (an error finding)
  2  usage error, I/O error, encoding refusal, invalid register map or scenario
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import TextIO

from ..bench import ScenarioError, load_scenario_file, play_scenario
from ..capture import CaptureError, read_capture
from ..codec import FORMATS, detect_content_format
from ..decode import MapInvalidError, load_map_file
from ..diagnostics.engine import analyse, summarize_frames, timing_info
from ..model import CaptureInfo, Frame
from ..report import render_explain, render_markdown, stream_json
from ..selftest import run_selftest

WIRE_FORMATS = ("auto",) + FORMATS
OUTPUT_FORMATS = ("md", "json")


class _UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # argparse would print and exit; we return exit 2 from main()
        raise _UsageError(message)


def _build_parser() -> _Parser:
    common = _Parser(add_help=False)
    common.add_argument("--format", dest="fmt", default=argparse.SUPPRESS,
                        help="wire format auto|rtu|ascii|tcp (report also accepts md|json as its output format)")
    common.add_argument("--baud", default=argparse.SUPPRESS, help="baud rate for timing checks")
    common.add_argument("--quiet", action="store_true", default=argparse.SUPPRESS)
    common.add_argument("--fail-fast", dest="fail_fast", action="store_true", default=argparse.SUPPRESS)
    common.add_argument("--out", default=argparse.SUPPRESS, help="write output to a file")

    parser = _Parser(
        prog="framewright",
        description="FrameWright — Modbus RTU/ASCII/TCP frame parser and diagnostic suite",
    )
    sub = parser.add_subparsers(dest="cmd", parser_class=_Parser)

    p = sub.add_parser("parse", parents=[common], help="split and parse, one line per frame")
    p.add_argument("capture")

    p = sub.add_parser("check", parents=[common], help="parse plus register-map decoding and range checks")
    p.add_argument("capture")
    p.add_argument("--map", dest="map_path", required=True)

    p = sub.add_parser("report", parents=[common], help="full Markdown or JSON report")
    p.add_argument("capture")
    p.add_argument("--map", dest="map_path")

    p = sub.add_parser("explain", parents=[common], help="one frame, field by field, with hints")
    p.add_argument("capture")
    p.add_argument("--frame", type=int, required=True)
    p.add_argument("--map", dest="map_path")

    p = sub.add_parser("replay", parents=[common], help="play a scripted device and write a capture")
    p.add_argument("scenario")

    sub.add_parser("selftest", parents=[common], help="run the built-in golden vectors without pytest")
    return parser


def _frame_line(frame: Frame) -> str:
    unit = "-" if frame.unit is None else str(frame.unit)
    func = "-" if frame.function is None else f"0x{frame.function:02X}"
    return (
        f"#{frame.index} offset={frame.offset} len={frame.length} unit={unit} func={func} "
        f"kind={frame.kind} verdict={frame.verdict} code={frame.code} message={frame.message}"
    )


def _resolve_wire(fmt_val: str | None) -> str:
    if fmt_val is None:
        return "auto"
    if fmt_val not in WIRE_FORMATS:
        raise _UsageError(f"--format must be one of {', '.join(WIRE_FORMATS)}")
    return fmt_val


def _run(argv) -> int:
    parser = _build_parser()
    ns = parser.parse_args(argv)
    cmd = getattr(ns, "cmd", None)
    if cmd is None:
        raise _UsageError("missing subcommand (parse, check, report, explain, replay, selftest)")

    fmt_val = getattr(ns, "fmt", None)
    baud_raw = getattr(ns, "baud", None)
    baud: int | None = None
    if baud_raw is not None:
        try:
            baud = int(baud_raw)
        except (TypeError, ValueError) as exc:
            raise _UsageError("--baud requires an integer baud rate") from exc
        if baud <= 0:
            raise _UsageError("--baud must be a positive integer")
    quiet = bool(getattr(ns, "quiet", False))
    fail_fast = bool(getattr(ns, "fail_fast", False))
    out_path = getattr(ns, "out", None)

    if cmd == "selftest":
        return run_selftest()

    if cmd == "replay":
        scenario = load_scenario_file(ns.scenario)
        result = play_scenario(scenario)
        if out_path:
            with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(result.capture_text)
            if not quiet:
                print(f"Wrote {result.total_frames} frame(s) to {out_path} "
                      f"(baud {result.baud}, gap {result.gap_ms} ms)")
        elif not quiet:
            sys.stdout.write(result.capture_text)
        if result.assertion_failures:
            for failure in result.assertion_failures:
                print(f"assertion failed: {failure}", file=sys.stderr)
            return 1
        return 0

    if cmd == "report":
        if fmt_val is None:
            wire = "auto"
            out_fmt = None
        elif fmt_val in WIRE_FORMATS:
            wire = fmt_val
            out_fmt = None
        elif fmt_val in OUTPUT_FORMATS:
            wire = "auto"
            out_fmt = fmt_val
        else:
            raise _UsageError("--format for report must be md, json, auto, rtu, ascii or tcp")
        if out_fmt is None:
            if out_path and out_path.lower().endswith(".json"):
                out_fmt = "json"
            else:
                out_fmt = "md"
        return _cmd_report(ns, wire, out_fmt, out_path, baud, fail_fast, quiet)

    wire = _resolve_wire(fmt_val)

    if cmd == "parse":
        cap = read_capture(ns.capture)
        resolved = detect_content_format(cap.data) if wire == "auto" else wire
        lines: list[str] = []
        errors = 0
        for frame in analyse(cap.data, content_format=resolved, timestamps=cap.timestamps,
                             baud=baud, fail_fast=fail_fast):
            line = _frame_line(frame)
            lines.append(line)
            if frame.verdict == "error":
                errors += 1
            if not quiet:
                print(line)
        if out_path:
            with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write("\n".join(lines) + ("\n" if lines else ""))
        return 1 if errors else 0

    if cmd == "check":
        regmap = load_map_file(ns.map_path)
        cap = read_capture(ns.capture)
        resolved = detect_content_format(cap.data) if wire == "auto" else wire
        errors = 0
        for frame in analyse(cap.data, content_format=resolved, timestamps=cap.timestamps,
                             regmap=regmap, baud=baud, fail_fast=fail_fast):
            if frame.verdict == "error":
                errors += 1
            if not quiet:
                print(_frame_line(frame))
                for entry in frame.decoded:
                    print(f"    decoded {entry['address']}: {entry['value']} {entry.get('unit', '')} "
                          f"({entry['type']} raw {entry['raw']})")
        return 1 if errors else 0

    if cmd == "explain":
        regmap = load_map_file(ns.map_path) if ns.map_path else None
        cap = read_capture(ns.capture)
        resolved = detect_content_format(cap.data) if wire == "auto" else wire
        frames = list(analyse(cap.data, content_format=resolved, timestamps=cap.timestamps,
                              regmap=regmap, baud=baud, fail_fast=False))
        if ns.frame < 0 or ns.frame >= len(frames):
            raise _UsageError(
                f"frame index {ns.frame} is out of range (capture has {len(frames)} frame(s))"
            )
        frame = frames[ns.frame]
        print(render_explain(frame), end="")
        return 1 if frame.verdict == "error" else 0

    raise _UsageError(f"unknown subcommand {cmd!r}")


def _cmd_report(ns, wire: str, out_fmt: str, out_path: str | None, baud: int | None,
                fail_fast: bool, quiet: bool) -> int:
    regmap = load_map_file(ns.map_path) if getattr(ns, "map_path", None) else None
    cap = read_capture(ns.capture)
    resolved = detect_content_format(cap.data) if wire == "auto" else wire
    timing = timing_info(cap.has_timestamps, baud)

    def factory():
        return analyse(cap.data, content_format=resolved, timestamps=cap.timestamps,
                       regmap=regmap, baud=baud, fail_fast=fail_fast)

    summary = summarize_frames(factory(), timing)
    total = summary.accepted + summary.warnings + summary.errors
    info = CaptureInfo(
        name=cap.source or os.path.basename(ns.capture),
        format=resolved,
        bytes=len(cap.data),
        frames=total,
    )

    if out_fmt == "json":
        if out_path:
            with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
                stream_json(fh, info, summary, factory)
            if not quiet:
                _print_summary(info, summary)
                print(f"Wrote {out_path}")
        else:
            stream_json(sys.stdout, info, summary, factory)
    else:
        frames = list(factory())
        text = render_markdown(info, summary, frames)
        if out_path:
            with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            if not quiet:
                _print_summary(info, summary)
                print(f"Wrote {out_path}")
        else:
            sys.stdout.write(text)
    return 1 if summary.errors > 0 else 0


def _print_summary(info: CaptureInfo, summary) -> None:
    print(f"Frames: {info.frames}")
    print(f"Accepted: {summary.accepted}")
    print(f"Warnings: {summary.warnings}")
    print(f"Errors: {summary.errors}")


def main(argv=None) -> int:
    try:
        return _run(argv)
    except _UsageError as exc:
        print(f"error: usage: {exc}", file=sys.stderr)
        return 2
    except CaptureError as exc:
        print(f"error: {exc.format()}", file=sys.stderr)
        return 2
    except MapInvalidError as exc:
        print(f"error: {exc.format()}", file=sys.stderr)
        return 2
    except ScenarioError as exc:
        print(f"error: E_SCENARIO: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:  # pragma: no cover - e.g. piping to head
        return 0
