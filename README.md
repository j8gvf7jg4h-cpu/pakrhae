# FrameWright

**An industrial Modbus frame parser and diagnostic suite that tells you *why* a frame is wrong.**

FrameWright reads a capture of industrial serial or TCP traffic and answers, frame by frame, not
only *whether* a frame is valid but which field is at fault, at what byte offset, which rule was
broken and what the most likely repair is. It parses Modbus RTU, Modbus ASCII and Modbus TCP, and
ships with the test suite that proves it.

**Discipline: Precision** — Code Olympics Winter Championship 2026.
**Team:** Park Hae Yong (solo entry). **Lane:** Precision.
**Runtime:** Python 3.11+ (built and measured on Python 3.12.16), **standard library only**, no
network access, no API keys, no paid service.

| | |
|---|---|
| One command to run it | `python -m framewright report demo/plant_demo.hex` |
| One command to run every test | `python -m pytest -q` |
| Built-in check with no test framework | `python -m framewright selftest` |

![FrameWright report](gallery/04_report.png)

*A 75-second English walkthrough (1080p) is in [video/framewright_demo_1080p.mp4](video/framewright_demo_1080p.mp4),
and five 1920×1080 stills are in [gallery/](gallery/).*

---

## 1. How to run

Requires Python 3.11 or newer. Nothing else is needed to run FrameWright.

```sh
# 1. Regenerate the demo capture from its committed scenario (optional; demo/plant_demo.hex is committed)
python -m framewright replay demo/plant_demo.json --out demo/plant_demo.hex

# 2. Full Markdown report for the demo capture
python -m framewright report demo/plant_demo.hex

# 3. One frame, field by field, with the offending byte and the repair hint
python -m framewright explain demo/plant_demo.hex --frame 7

# 4. Parse plus register-map decoding and range checks
python -m framewright check demo/plant_demo.hex --map demo/plant_map.json

# 5. Built-in golden-vector checks, no pytest needed
python -m framewright selftest
```

Commands and exit codes:

| Command | Purpose | Exit 0 | Exit 1 | Exit 2 |
|---|---|---|---|---|
| `parse <capture>` | Split and parse, one line per frame | all frames accepted | any frame rejected | usage or I/O error |
| `check <capture> --map <map.json>` | Parse plus map-aware decoding and range checks | no error findings | any error finding | map invalid, usage, I/O |
| `report <capture> [--format md\|json] [--out <path>] [--map <map.json>]` | Full report | no error findings | any error finding | usage or I/O |
| `explain <capture> --frame <n> [--map <map.json>]` | One frame, field by field, with offsets and hints | frame accepted | frame rejected | frame index out of range, usage |
| `replay <scenario.json> --out <capture.hex>` | Play a scripted device and write a capture | scenario played | scenario assertion failed | scenario invalid |
| `selftest` | Run the built-in vectors without pytest | vectors pass | a vector fails | — |

Global options: `--format auto|rtu|ascii|tcp` (default `auto`; for `report` the same option also
accepts `md|json` as the output format), `--baud <n>` to enable timing checks (default: timing
checks are skipped and the report says so), `--quiet`, `--fail-fast`, `--out <path>`.

**Capture inputs**

| Container | Detection | Content |
|---|---|---|
| Binary | not decodable as UTF-8 text, or contains text control bytes | raw ADU bytes, one stream |
| Hex text | UTF-8 text lines of hex pairs | optional `[hh:mm:ss.mmm]` timestamp per frame, `#` comments, blank lines, spaces optional, upper or lower case |
| JSONL | first non-blank line starts with `{` | one object per frame: `bytes_hex`, optional `ts` (ISO-8601 with milliseconds, or number of ms), optional `byte_ts` (per-byte arrival times in ms), optional `direction` |

Refusals are explicit: a UTF-8 byte-order mark, UTF-16 content or a stray non-hex character is
reported with its line and column (or byte offset), never silently skipped.

The demo capture is synthetic: it was recorded by the committed replay scenario, not on real
plant hardware.

---

## 2. How the tests are run

One command, from the repository root, offline and deterministic:

```sh
python -m pytest -q
```

`pytest` is the only test dependency (`pip install -r requirements-dev.txt` if it is not already
installed). The suite runs with sockets disabled — `conftest.py` replaces the socket module for
every test, and `P-08` checks that reaching for the network raises.

* Run only the red-team sessions: `python -m pytest -q tests/redteam`
* Run only the golden vectors: `python -m pytest -q tests/vectors`
* Run without pytest at all: `python -m framewright selftest`

The suite collects **168 tests**: the 100 catalogued edge cases (one test per case, IDs
`F-01` … `R-08`) plus 68 supporting tests (golden vectors, the diagnostic code table, red-team
sessions, replay bench, report consistency, CLI entry point).

---

## 3. The decisions

**A codec seam, not a monolith.** Everything protocol-specific sits behind one interface,
`FrameCodec`, with four operations: `claims`, `iter_slices`, `parse`, `encode`. The diagnostic
engine asks the registry for a codec by name and never imports RTU, ASCII or TCP directly, so a
bug in the TCP codec cannot reach the RTU diagnostic engine. Function-level semantics (quantities,
byte counts, exceptions) live once in `codec/pdu.py` and are shared by all three encodings.

**Integrity outranks function codes.** Findings are reported in a fixed precedence order
(`framewright/model/__init__.py`, `PRECEDENCE`). A corrupted frame rarely keeps a meaningful
function code: reporting "unknown function 0x41" when the true cause is one flipped bit sends the
engineer in the wrong direction. So `E_CRC` / `E_LRC` are reported before function, addressing and
semantic findings, and a frame that fails its CRC stops at the integrity layer instead of guessing
at fields that may be garbage.

**RTU boundaries are recovered from the protocol, then from the CRC.** An RTU stream has no
frame delimiter; the boundary is a 3.5-character silent interval that a byte capture does not
contain. The splitter therefore derives the expected length from the function code (fixed lengths
for 01–06, byte-count lengths for 01–04 responses and 0F/10 requests, CRC-validated boundary search
for unsupported/unknown functions). When the candidate frame fails its CRC, the splitter looks
inside it for a clean frame start: if a later frame parses without error, the bytes before it are
reported as `E_SYNC_LOSS` and the frame is recovered; a recovered candidate that itself has
findings does not trigger a resynchronisation (otherwise a CRC computed over a sub-range would be
mistaken for a new frame).

**Timing checks are opt-in and never silently pass.** T3.5 uses the character-time derivation
from the Modbus serial-line specification (11 bits per character × 3.5 / baud: 4.010 ms at 9600,
0.334 ms at 115200). Without `--baud` or without timestamps the report records
`"checked": false` together with the reason.

**Decoding is map-driven and strict.** A register map is validated completely before any frame
is read: unknown types, duplicate addresses, a 32-bit value at an odd register offset or a zero
scale reject the map with `E_MAP_INVALID` (exit 2). Decoding rejects an address with no aligned
entry (`E_MAP_UNKNOWN_REF`), non-finite floats (`E_VALUE_NOT_FINITE`), subnormals (warning
`W_SUBNORMAL`) and values outside the declared range (`E_VALUE_RANGE`). Scaled values are rounded
to 9 decimal places to remove floating noise, except subnormal magnitudes which are kept intact.

**Streaming, bounded memory.** `analyse()` is a lazy generator and the JSON report is written in
two streaming passes (summary, then frames), so a 10 MB capture of 1.25 million frames is processed
without holding the report in memory. Measured peak traced memory while streaming is 15.7 kB,
constant from 10,000 to 100,000 frames (§7).

**Zero runtime dependencies, one test dependency.** The whole product is the Python standard
library. Generative checks (10,000 random seeds, a 100,000-frame mutation sweep, truncation
lattices) are deterministic seeded loops in pytest rather than a fuzzing framework, so the suite
needs only pytest to run and reproduces identically on any machine.

**Determinism.** No timestamp of "now" is placed inside a report, no unordered set is iterated
for output, and every table is sorted. The same capture renders byte-identically every time
(`P-04`, `P-05`, `R-08`).

**Deliberately not built:** live serial or TCP polling of hardware, a GUI, a database, user
accounts, any paid service or API key, and decoding of coil/discrete-input maps.

---

## 4. Edge cases covered

Every case below is one test function whose docstring carries its ID and the judges' bucket it
answers (*malformed*, *normal*, *ambiguous*, *empty*, *huge*).

| Group | Cases | Test file | What it covers |
|---|---:|---|---|
| Framing | 11 | `tests/test_framing.py` | boundaries, minimum length, trailing bytes, lost synchronisation, ASCII delimiters |
| Integrity | 10 | `tests/test_integrity.py` | CRC-16 and LRC, byte-order / scope / init hypotheses, full single-bit sweep of a 16-byte frame |
| Addressing | 6 | `tests/test_addressing.py` | unit id range, broadcast, request/response pairing mismatch |
| Function | 7 | `tests/test_function.py` | supported round trips, reserved, out-of-scope and unknown function codes, exception reply |
| Length | 8 | `tests/test_length.py` | quantity zero and limits, byte-count consistency, truncated response, padding |
| Exception | 4 | `tests/test_exception.py` | exception replies, unknown code, over-long payload, 0x80 reserved |
| TCP | 10 | `tests/test_tcp.py` | MBAP protocol id, length field, ceiling, transaction reuse, unit zero, RTU-in-TCP |
| Decoding | 9 | `tests/test_decoding.py` | register map validation, word order, scaling, range, NaN, subnormal, odd-offset read |
| Timing | 6 | `tests/test_timing.py` | silent interval under/over at 9600 and 115200, in-frame byte gap, backwards timestamps, skipped checks |
| Input | 13 | `tests/test_input.py` | hex/JSONL/binary containers, BOM, UTF-16, invalid hex with line and column, 10 MB capture, 1 MB line, missing path, directory |
| Properties | 8 | `tests/properties/test_properties.py` | random bytes, round trip, truncation lattice, determinism, 8 parallel runs, 100,000 mutations, bounded memory, offline |
| CLI | 8 | `tests/cli/test_cli.py` | exit codes 0/1/2, JSON schema and key order, Markdown sections, quiet + fail-fast, `--out`, identical reruns |

Bucket distribution of the 100 catalogued cases: **malformed 45, normal 32, ambiguous 15, empty 4,
huge 4**.

Supporting tests:

| File | Tests | What it adds |
|---|---:|---|
| `tests/vectors/test_golden_vectors.py` | 10 | published specification vectors, independent oracle agreement, CRC check value 0x4B37, LRC 0x7E |
| `tests/test_code_table.py` | 35 | every diagnostic code fires on a sample and stays silent on a clean capture |
| `tests/redteam/test_redteam.py` | 14 | the four judge buckets typed the way an unfriendly judge would |
| `tests/test_bench.py` | 6 | replay bench, fault injector, committed demo reproducibility |
| `tests/cli/test_report_consistency.py` | 2 | JSON and Markdown numbers must agree |
| `tests/cli/test_cli.py` (extra) | 1 | the real `python -m framewright selftest` entry point |

**Independent oracles.** `tests/oracle.py` is a separate, bitwise implementation of CRC-16/MODBUS,
LRC and frame construction. It imports nothing from FrameWright and is checked against the
published vectors before any test trusts it. Expected values come from the specification, from
hand-derived bytes, or from this oracle — never from a run of the program under test.

---

## 5. Edge cases not covered

Stated plainly, because a claim with no test behind it counts against the submission:

* **Live hardware, serial ports and TCP sockets.** FrameWright parses captures; it never opens a
  port or a socket.
* **Electrical-layer faults.** Parity/framing errors, baud mismatch artefacts that alter byte
  timing in ways a capture does not record, and line noise bursts longer than the resynchronisation
  window are seen only as bytes, not as electrical events.
* **RTU over TCP gateways with timing quirks.** A TCP capture is never subjected to serial timing
  checks.
* **Function code payloads beyond classification.** Functions 07, 08, 0B, 0C, 11, 14–18, 20–24 and
  2B are recognised as valid but out of scope (`E_FUNC_UNSUPPORTED`); their payloads are not
  interpreted.
* **Vendor dialects and extensions.** User-defined function codes are reported as
  `E_FUNC_UNKNOWN`; manufacturer-specific register semantics live only in the register map.
* **Coil and discrete-input decoding.** The register map decodes holding (4xxxx) and input
  (3xxxx) registers only; coil/discrete responses are checked for framing and byte count but not
  mapped to engineering units.
* **Large multi-unit maps beyond the capture's map file.** An address absent from the map is an
  error (`E_MAP_UNKNOWN_REF`), not a warning.
* **ASCII endpoint edge cases.** A raw text file of ASCII frames is accepted; mixed binary and
  ASCII content in one capture is not.

---

## 6. AI tools: how they were used

The event rule: *"Allowed. Someone on the team must be able to explain every part of the code, and
the README says how the tools were used."*

> This project was built during the 72-hour window with AI assistants used as tools: for
> reviewing the diagnostic code table, for reviewing and criticising test cases, and for
> proof-reading the README. The design decisions, the specification constants, every test's
> expected value and every line of the implementation were reviewed by the author, who can
> explain any part of the code on request. No code was generated before the kickoff.

---

## 7. Measured performance

Measured on the build machine (Linux container, Python 3.12.16) with the committed tool
`tools/measure_perf.py`, which streams an 8-byte RTU request repeated N times through
`analyse()` without retaining frames:

```sh
python tools/measure_perf.py 10000 100000 1000000
python tools/measure_perf.py 10000 100000 --trace
```

| Frames | Capture bytes | Wall time | Throughput | Peak traced memory (`tracemalloc`) |
|---:|---:|---:|---:|---:|
| 10,000 | 80,000 | 0.125 s | 80,214 frames/s | 15.7 kB |
| 100,000 | 800,000 | 1.220 s | 81,955 frames/s | 15.7 kB |
| 1,000,000 | 8,000,000 | 11.878 s | 84,188 frames/s | not traced (≈ 0.1 s per 10k extrapolates constant) |

* Memory is bounded and independent of frame count: the traced peak is identical (15.7 kB) for
  10,000 and 100,000 frames, and the process RSS delta was 0 kB (allocator reuse). The same
  bounded-memory property is asserted in the suite by `P-07` under a 2 MB ceiling.
* Test suite wall time: **168 tests, 31.47 s** on the build tree and **32.55 s** from a fresh
  `git clone` (§`docs/EVIDENCE.md` records both commands and results).
* Throughput depends on the machine; the numbers above are the measured values on this one, not
  promise of performance elsewhere.

---

## 8. Reproduction of the demo

The demo is a synthetic bench session for a pump skid with two units, one injected CRC byte-order
fault and one quantity-above-limit request, plus an out-of-range temperature for the map check.
Scenario and map are committed, and the capture is regenerated byte-identically:

```sh
python -m framewright replay demo/plant_demo.json --out demo/plant_demo.hex   # exit 0, 18 frames
python -m framewright report demo/plant_demo.hex                              # exit 1, 18 frames: 16 ok, 1 E_CRC, 1 E_QUANTITY_OVER_LIMIT
python -m framewright explain demo/plant_demo.hex --frame 7                   # exit 1, CRC 0x003B vs 0x3B00, hint swap_crc_bytes
python -m framewright check demo/plant_demo.hex --map demo/plant_map.json     # exit 1, adds E_VALUE_RANGE at 40001 (999.9 > 150 degC)
```

The report shows 18 frames: 16 accepted, one `E_CRC` on frame 7 whose hint `swap_crc_bytes` is
produced because reversing the two CRC bytes makes the CRC validate, one `E_QUANTITY_OVER_LIMIT`
on frame 8 (quantity 130 against the 125-register limit, answered by the device with exception
code 03), and — with the register map — one `E_VALUE_RANGE` on frame 13.

---

## 9. Repository layout

```
framewright/            the package (standard library only)
  model/                Frame, Field, Finding, Report — dataclasses, no I/O
  integrity/            CRC-16/MODBUS, LRC, repair hypotheses
  codec/                FrameCodec seam; rtu.py, ascii.py, tcp.py, shared pdu.py
  capture/              binary, hex-text and JSONL readers with explicit refusals
  decode/               register map schema, typed decoding, word order, range checks
  diagnostics/          code table, precedence, streaming engine, pairing, timing
  report/               JSON stream, Markdown tables, explain view
  bench/                replay scenario player and fault injector (demo only)
  cli/                  parse, check, report, explain, replay, selftest and exit codes
  selftest.py           golden vectors without pytest
tests/                  pytest suite (168 tests)
demo/                   plant_demo.json, plant_demo.hex, plant_map.json
docs/                   DESIGN.md, EVIDENCE.md, REVIEW.md
gallery/                five 1920×1080 stills
video/                  framewright_demo_1080p.mp4
tools/measure_perf.py   performance measurement command used in §7
```

---

## 10. Team and submission

* **Team member:** Park Hae Yong (solo entry), Precision lane.
* **Regulation checklist and links:** [SUBMISSION.md](SUBMISSION.md).
* **Evidence behind every number in this README:** [docs/EVIDENCE.md](docs/EVIDENCE.md).
* **Five-perspective self review:** [docs/REVIEW.md](docs/REVIEW.md).
* **Design re-expressed inside the repository:** [docs/DESIGN.md](docs/DESIGN.md).
