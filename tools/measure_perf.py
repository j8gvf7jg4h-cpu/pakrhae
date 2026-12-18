#!/usr/bin/env python3
"""Measure FrameWright streaming throughput and peak memory on this machine.

Usage:
    python tools/measure_perf.py 10000 100000 1000000
    python tools/measure_perf.py 10000 --trace

The capture is the 8-byte read-holding-registers request 01 03 00 00 00 02 C4 0B
repeated N times, parsed with the streaming diagnostic engine without retaining
frames.  Wall time is time.perf_counter(); memory is tracemalloc peak with
--trace, otherwise the process max RSS reported by resource.getrusage().
"""
from __future__ import annotations

import argparse
import gc
import os
import resource
import sys
import time
import tracemalloc

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from framewright.diagnostics.engine import analyse

FRAME = bytes.fromhex("01 03 00 00 00 02 C4 0B")


def rss_kb() -> int:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


def run(n: int, trace: bool) -> dict:
    data = FRAME * n
    gc.collect()
    before_rss = rss_kb()
    if trace:
        tracemalloc.start()
    start = time.perf_counter()
    count = 0
    errors = 0
    for frame in analyse(data, content_format="rtu"):
        count += 1
        if frame.verdict != "ok":
            errors += 1
    elapsed = time.perf_counter() - start
    peak_kb = None
    if trace:
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        peak_kb = peak_bytes / 1024.0
    after_rss = rss_kb()
    return {
        "frames": count,
        "errors": errors,
        "bytes": len(data),
        "seconds": elapsed,
        "frames_per_s": count / elapsed if elapsed else 0.0,
        "rss_before_kb": before_rss,
        "rss_after_kb": after_rss,
        "rss_delta_kb": after_rss - before_rss,
        "tracemalloc_peak_kb": peak_kb,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("sizes", nargs="+", type=int)
    parser.add_argument("--trace", action="store_true", help="also record tracemalloc peak")
    args = parser.parse_args(argv)
    print("frames\tbytes\tseconds\tframes/s\trss_delta_kB\ttrace_peak_kB")
    for n in args.sizes:
        r = run(n, args.trace)
        print(
            f"{r['frames']}\t{r['bytes']}\t{r['seconds']:.3f}\t{r['frames_per_s']:.0f}\t"
            f"{r['rss_delta_kb']}\t"
            + (f"{r['tracemalloc_peak_kb']:.1f}" if r["tracemalloc_peak_kb"] is not None else "-")
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
