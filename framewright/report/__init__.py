"""JSON and Markdown renderers, plus the field-by-field ``explain`` view.

Both renderers read the same Frame model, so the JSON report, the Markdown
report and ``explain`` can never disagree (DESIGN_SPEC §3.3).  Nothing here
inserts a "now" timestamp or iterates an unordered set: the same capture
renders byte-identically every time (DESIGN_SPEC §3.4).
"""
from __future__ import annotations

import json
from typing import Any, Iterable, Iterator, TextIO

from ..model import SCHEMA_VERSION, CaptureInfo, Frame, Summary


def _timing_lines(timing: dict[str, Any]) -> list[str]:
    lines = [f"- checked: {'yes' if timing.get('checked') else 'no'}"]
    lines.append(f"- baud: {timing.get('baud') if timing.get('baud') is not None else 'not specified'}")
    if timing.get("reason"):
        lines.append(f"- reason: {timing['reason']}")
    return lines


def render_markdown(info: CaptureInfo, summary: Summary, frames: Iterable[Frame]) -> str:
    lines: list[str] = []
    lines.append(f"# FrameWright report — {info.name}")
    lines.append("")
    lines.append("## Verdict summary")
    lines.append(f"- Frames: {summary.accepted + summary.warnings + summary.errors}")
    lines.append(f"- Accepted: {summary.accepted}")
    lines.append(f"- Warnings: {summary.warnings}")
    lines.append(f"- Errors: {summary.errors}")
    lines.append(f"- Format: {info.format}")
    lines.append(f"- Bytes: {info.bytes}")
    lines.append("")

    lines.append("## Frames")
    lines.append("")
    lines.append("| # | Offset | Len | Unit | Func | Kind | Verdict | Code | Message |")
    lines.append("|---:|---:|---:|---:|---:|---|---|---|---|")
    for frame in frames:
        unit = "" if frame.unit is None else str(frame.unit)
        func = "" if frame.function is None else f"0x{frame.function:02X}"
        msg = frame.message.replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {frame.index} | {frame.offset} | {frame.length} | {unit} | {func} | {frame.kind} | "
            f"{frame.verdict} | {frame.code} | {msg} |"
        )
    lines.append("")

    lines.append("## Error histogram")
    lines.append("")
    lines.append("| Code | Count |")
    lines.append("|---|---:|")
    for code, count in summary.by_code.items():
        lines.append(f"| {code} | {count} |")
    lines.append("")

    lines.append("## Per-unit health")
    lines.append("")
    lines.append("| Unit | Frames | Accepted | Warnings | Errors |")
    lines.append("|---:|---:|---:|---:|---:|")
    for unit, stats in summary.by_unit.items():
        lines.append(
            f"| {unit} | {stats['frames']} | {stats['ok']} | {stats['warnings']} | {stats['errors']} |"
        )
    lines.append("")

    lines.append("## Timing")
    lines.append("")
    lines.extend(_timing_lines(summary.timing))
    lines.append("")
    return "\n".join(lines)


def render_json_dict(report_dict: dict[str, Any]) -> str:
    return json.dumps(report_dict, indent=2, ensure_ascii=False) + "\n"


def stream_json(
    out: TextIO,
    info: CaptureInfo,
    summary: Summary,
    frame_iter_factory,
) -> None:
    """Write the JSON report without holding every frame in memory.

    ``frame_iter_factory()`` must return a fresh iterator over the frames;
    the summary is computed by the caller in an earlier streaming pass.
    """
    out.write("{\n")
    out.write(f'  "schema_version": "{SCHEMA_VERSION}",\n')
    out.write('  "capture": ' + json.dumps(info.to_dict(), ensure_ascii=False) + ",\n")
    out.write('  "summary": ' + json.dumps(summary.to_dict(), ensure_ascii=False) + ",\n")
    out.write('  "frames": [')
    first = True
    for frame in frame_iter_factory():
        if first:
            out.write("\n")
            first = False
        else:
            out.write(",\n")
        block = json.dumps(frame.to_dict(), indent=2, ensure_ascii=False)
        indented = "\n".join("    " + line for line in block.splitlines())
        out.write("    " + indented.lstrip())
    if not first:
        out.write("\n  ")
    out.write("]\n")
    out.write("}\n")


def render_explain(frame: Frame) -> str:
    lines: list[str] = []
    lines.append(
        f"Frame {frame.index} — {frame.format}, offset {frame.offset}, {frame.length} byte(s)"
    )
    lines.append("")
    if not frame.fields:
        lines.append("  (no fields could be parsed)")
    for f in frame.fields:
        value = f"0x{f.value:02X}" if isinstance(f.value, int) else str(f.value)
        display = f.display if f.display is not None else value
        end = f.start + f.length
        lines.append(f"  {f.name:<12} {display:<44} bytes {f.start}..{end}")
    lines.append("")
    verdict = frame.verdict
    lines.append(f"Verdict: {verdict} — {frame.code} — {frame.message}")
    findings = frame.sorted_findings
    if findings:
        lines.append("")
        lines.append("Findings (in reporting order):")
        for i, f in enumerate(findings, 1):
            where = ""
            if f.field is not None and f.start is not None and f.end is not None:
                where = f" [{f.field} @ bytes {f.start}..{f.end}]"
            lines.append(f"  {i}. {f.code} ({f.severity}){where}: {f.message}")
            if f.rule:
                lines.append(f"     rule: {f.rule}")
            if f.hints:
                lines.append(f"     hints: {', '.join(f.hints)}")
    if frame.hints:
        lines.append("")
        lines.append(f"Repair hints: {', '.join(frame.hints)}")
    if frame.decoded:
        lines.append("")
        lines.append("Decoded values:")
        for entry in frame.decoded:
            lines.append(
                f"  {entry['address']}: {entry['value']} {entry.get('unit', '')} "
                f"({entry['type']} raw {entry['raw']}, scale {entry['scale']})"
            )
    lines.append("")
    return "\n".join(lines)
