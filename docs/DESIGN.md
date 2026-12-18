# DESIGN — FrameWright

**An industrial frame parser and diagnostic suite for Modbus RTU, Modbus ASCII and Modbus TCP,
with the test suite that proves it.**

Lane: **Precision**. Team of one (Park Hae Yong). Runtime: Python 3.11+, standard library only.

This document re-expresses the project's design inside the repository after kickoff
(2026-12-19 03:00 KST). It describes what was built and why.

---

## 1. Why Precision, and why this project

The Precision lane is judged on *"correctness under hostile input, and how well your tests cover
the edge cases"*. The organisers also state what judges will do: *"Judges then feed the program
inputs of their own: empty, malformed, huge or ambiguous."* That sentence is a test plan handed
over in advance. FrameWright is built around the four buckets it names.

The domain is the instrumentation layer around mechanical plant. Existing Modbus libraries
*build* frames. On a bench, the problem is the opposite: a frame arrived that the device does not
accept, and the question is which field is wrong. FrameWright takes the diagnostic direction:
CRC byte order, a quantity that exceeds the specification limit, a gap under the 3.5-character
silent interval, a broadcast that a slave answered anyway.

One sentence: *FrameWright reads a capture of industrial serial or TCP traffic and answers, frame
by frame, not only whether a frame is valid but why it is not — naming the field, the byte offset,
the rule that was broken and the most likely repair.*

## 2. Scope

| | Item |
|---|---|
| **Must** | RTU framing: address, function, data, CRC-16/MODBUS, silent-interval timing |
| **Must** | TCP framing: MBAP header (transaction, protocol, length, unit) plus PDU |
| **Must** | Diagnostic model: stable code per finding, byte offsets, rule citation, repair hint |
| **Must** | Capture readers: raw binary, hex text with optional timestamps, JSONL |
| **Must** | Register map: typed decode (int16, uint16, int32, uint32, float32, word order), scale, range |
| **Must** | Reports: JSON (machine) and Markdown (human), exit codes 0/1/2 |
| **Must** | Test suite runnable with one command, independent oracles |
| **Should** | ASCII framing with LRC; replay bench; streaming reader with bounded memory |
| **Won't** | Live serial/TCP polling, GUI, database, user accounts, paid services or API keys |

## 3. Architecture

| Module | Responsibility | Depends on |
|---|---|---|
| `__main__.py` | CLI entry | cli |
| `cli/` | argument parsing, exit-code policy, output routing | diagnostics, report, capture, decode, bench |
| `capture/` | readers for binary, hex text (optional timestamps) and JSONL | nothing |
| `codec/` | `rtu.py`, `ascii.py`, `tcp.py`; each implements the `FrameCodec` seam; shared `pdu.py` | model, integrity, diagnostics (rule text) |
| `model/` | `Frame`, `Field`, `Finding`, `Report` — dataclasses, no I/O | nothing |
| `integrity/` | CRC-16/MODBUS, LRC, hypotheses (byte swap, wrong init, wrong scope) | nothing |
| `decode/` | register map loading, typed decoding, word order, scaling, range checks | model, diagnostics (rule text) |
| `diagnostics/` | rule table, precedence, streaming engine, pairing, timing | model, codec registry, decode |
| `report/` | JSON stream, Markdown renderers, histograms, stable ordering, explain view | model |
| `bench/` | scenario player, fault injector, capture writer (demo only) | codec, integrity |
| `tests/` | vectors, edge-case catalogue, properties, red team, CLI | framework: pytest only |

### 3.1 The seam

Everything domain-specific sits behind one interface: `FrameCodec` with four operations —
`claims(bytes)`, `iter_slices(stream)`, `parse(slice)`, `encode(frame)`. The core (model,
diagnostics, report) never imports a codec by name; it asks the registry in `codec/__init__.py`.
Function-level semantics live once in `codec/pdu.py` and are shared by all three encodings, so a
bug in TCP cannot reach the RTU diagnostic engine.

### 3.2 Data flow

capture file → reader (bytes + optional record timestamps) → splitter (slices, boundary findings)
→ codec (fields, integrity, PDU semantics) → engine (pairing, timing, transaction reuse, map
decode) → report model → JSON, Markdown or explain. The CLI is a thin shell over the report
model; `explain` renders one frame from the same model, so the two can never disagree.

### 3.3 Determinism

* Same bytes in, byte-identical report out: no timestamp of "now" in a report, no dictionary order
  from sets, sorted tables, fixed float handling.
* Frame indices are stream order; every offset is a byte offset from the start of the capture.
* Parallelism, if used at all, may not reorder output (`P-05` runs eight parallel analyses).

## 4. Interfaces

### 4.1 Command line

| Command | Exit 0 | Exit 1 | Exit 2 |
|---|---|---|---|
| `parse <capture>` | all frames accepted | any frame rejected | usage or I/O error |
| `check <capture> --map <map.json>` | no error findings | any error finding | map invalid, usage, I/O |
| `report <capture> [--format md\|json]` | no error findings | any error finding | usage or I/O |
| `explain <capture> --frame <n>` | frame accepted | frame rejected | frame index out of range, usage |
| `replay <scenario.json> --out <capture.hex>` | scenario played | scenario assertion failed | scenario invalid |
| `selftest` | vectors pass | a vector fails | — |

Global options: `--format auto|rtu|ascii|tcp` (`report` also accepts `md|json`), `--baud <n>`,
`--quiet`, `--fail-fast`, `--out <path>`.

### 4.2 Capture formats

| Format | Detection | Content |
|---|---|---|
| Binary | not decodable as UTF-8 text, or text control bytes present | raw ADU bytes, one stream |
| Hex text | UTF-8 text lines of hex pairs | optional `[hh:mm:ss.mmm]` per frame, `#` comments, blank lines, optional spaces, any case |
| JSONL | first non-blank line starts with `{` | `bytes_hex`, optional `ts` (ISO-8601 ms or numeric ms), optional `byte_ts` (per-byte arrival times), optional `direction` |

Refusals are explicit: UTF-8 BOM, UTF-16, stray non-hex character reported with line and column
or byte offset.

### 4.3 Report schema (JSON)

Top level: `schema_version` ("1"), `capture` (`name`, `format`, `bytes`, `frames`), `summary`
(`accepted`, `warnings`, `errors`, `by_code`, `by_unit`, `timing`), `frames` (array). Each frame:
`index`, `offset`, `length`, `unit`, `function`, `kind` (request/response/exception/unparsed),
`verdict` (ok/warning/error), `code`, `message`, `evidence` (`field_offsets`, `rule`,
`computed_crc`, `expected_crc`, `computed_lrc`, `expected_lrc` when relevant), `hints`, optional
`decoded`, optional `ts`, optional `transaction`. In `evidence`, `computed_crc` is the CRC
FrameWright calculated over the protected bytes and `expected_crc` is the CRC field as it arrived.

Markdown carries the same numbers as tables: five-line verdict summary, frame table, error
histogram, per-unit health, timing section. `tests/cli/test_report_consistency.py` fails if JSON
and Markdown disagree.

### 4.4 Register map (JSON)

```json
{"schema_version": "1",
 "units": [{"id": 1, "name": "Pump skid 2 — VFD cabinet",
            "registers": [{"address": 40001, "type": "uint16", "scale": 0.1,
                           "unit": "degC", "min": -40, "max": 150, "note": "winding temperature"}]}]}
```

Addresses are Modbus data-model addresses: 40001–49999 holding registers, 30001–39999 input
registers. `"addressing": "zero_based"` (optional) reads addresses as raw offsets in the area
named by `"area"` on each entry. Map validation rejects unknown types, duplicate addresses, a
zero scale, a 32-bit entry at an odd register offset, `min > max`, and non-finite numbers before
any frame is read (`E_MAP_INVALID`, exit 2).

## 5. Diagnostic model

### 5.1 Verdict precedence

1. Capture level: `E_IO`, `E_INPUT_ENCODING`, `E_EMPTY`.
2. Boundaries: `E_SYNC_LOSS`, `E_TRAILING_BYTES`, `E_TRUNCATED_MIN`.
3. TCP header: `E_PROTOCOL_ID`, `E_LENGTH_OVER_LIMIT`, `E_LENGTH_DECLARED_MISMATCH`,
   `E_TRUNCATED_PDU`.
4. Integrity: `E_CRC`, `E_LRC`, `E_ASCII_FRAME`.
5. Addressing: `E_UNIT_RANGE`, `E_UNIT_BROADCAST_RESPONSE`, `E_UNIT_MISMATCH`.
6. Function: `E_FUNC_RESERVED`, `E_FUNC_UNKNOWN`, `E_FUNC_UNSUPPORTED`.
7. Semantics: `E_QUANTITY_ZERO`, `E_QUANTITY_OVER_LIMIT`, `E_BYTE_COUNT_MISMATCH`,
   `E_EXCEPTION_PAYLOAD`, `E_EXCEPTION_CODE_UNKNOWN`.
8. Payload and map: `E_MAP_INVALID`, `E_MAP_UNKNOWN_REF`, `E_VALUE_RANGE`, `E_VALUE_NOT_FINITE`.
9. Warnings: `W_TIMING_GAP`, `W_TIMESTAMP_ORDER`, `W_UNIT_BROADCAST`, `W_UNIT_ZERO_TCP`,
   `W_TXN_REUSED`, `W_SUBNORMAL`.

A frame carries every finding that applies; its verdict code is the first error in this order,
or the first warning when no error applies, or `OK`. Integrity outranks function codes because a
corrupted frame rarely keeps a meaningful function code: reporting "unknown function 0x41" when
the true cause is one flipped bit sends the engineer in the wrong direction.

### 5.2 Codes

All 34 codes are listed in `framewright/model/__init__.py` (`CODE_SEVERITY`, `PRECEDENCE`) and
cited in `framewright/diagnostics/__init__.py` (`RULES`). `tests/test_code_table.py` proves that
every code fires on a sample and stays silent on a clean capture.

### 5.3 Evidence and hints

Every finding carries `field` and the absolute `start`/`end` byte range it blames, a `rule`
citation (for example "Modbus over Serial Line V1.02 §6.2.2 (CRC-16/MODBUS)") and, where
relevant, computed and expected CRC/LRC values. Hints are short mechanical hypotheses and are only
produced when the alternative validates: `swap_crc_bytes`, `crc_scope_excludes_address`,
`crc_init_should_be_ffff`, `looks_like_rtu`, `looks_like_tcp`, `gap_below_silent_interval`,
`quantity_exceeds_function_limit`, `byte_order_word_swapped`.

## 6. Specification constants

| Constant | Value | Source / derivation |
|---|---|---|
| CRC-16/MODBUS | reflected poly 0xA001, init 0xFFFF, no final XOR, low byte first | Modbus over Serial Line V1.02 §6.2.2 |
| LRC | two's complement of the byte sum, excluding colon and CRLF | Modbus over Serial Line V1.02 §6.1 |
| RTU minimum / maximum ADU | 4 / 256 bytes | serial line specification |
| PDU maximum | 253 bytes | 256 − address − CRC |
| MBAP header | 7 bytes: transaction (2), protocol (2, must be 0), length (2), unit (1) | Modbus Messaging on TCP/IP V1.0b |
| MBAP length field | unit id + PDU, so 2 to 254 | derived |
| Character time | 11 bits per character → 11 / baud seconds | serial line specification |
| t3.5 silent interval | 3.5 × 11 / baud → 4.010 ms at 9600, 0.334 ms at 115200 | derived |
| t1.5 within-frame gap | 1.5 × 11 / baud → 1.719 ms at 9600 | derived |
| Read coils / discrete inputs | 2000 per request | Modbus Application Protocol V1.1b3 |
| Read holding / input registers | 125 per request | same |
| Write multiple coils | 1968 per request | same |
| Write multiple registers | 123 per request | same |
| Unit id range | 0 to 247; 0 is broadcast | serial line specification |

Golden vectors (checked by `python -m framewright selftest` and `tests/vectors`):

| # | Frame (bytes as transmitted) | Expected |
|---|---|---|
| 1 | `01 03 00 00 00 02 C4 0B` | accepted, CRC 0x0BC4 low-first |
| 2 | `01 03 00 00 00 01 84 0A` | accepted |
| 3 | `11 03 00 6B 00 03 76 87` | accepted (specification worked example) |
| 4 | `01 03 04 00 0A 00 0B 9B F6` | accepted, decoded values 10 and 11 under a map |
| 5 | `01 01 00 00 00 0A BC 0D` / `01 01 02 FF 03 B8 0D` | read 10 coils request and response, byte count 2 |
| 6 | `3A 31 31 30 33 30 30 36 42 30 30 30 33 37 45 0D 0A` | ASCII frame for 11 03 00 6B 00 03, LRC 0x7E |
| 7 | `01 83 02 C0 F1` | exception 02 for function 03, kind=exception |
| 8 | `01 03 00 00 00 00 45 CA` | `E_QUANTITY_ZERO` |

## 7. Edge-case catalogue (100 cases)

| Group | Cases | Buckets |
|---|---:|---|
| Framing (`F-01`…`F-11`) | 11 | normal 4, malformed 5, ambiguous 1, empty 1 |
| Integrity (`C-01`…`C-10`) | 10 | normal 1, malformed 7, ambiguous 2 |
| Addressing (`A-01`…`A-06`) | 6 | normal 2, malformed 3, ambiguous 1 |
| Function (`U-01`…`U-07`) | 7 | normal 3, malformed 2, ambiguous 2 |
| Length (`L-01`…`L-08`) | 8 | malformed 7, ambiguous 1 |
| Exception (`X-01`…`X-04`) | 4 | normal 1, malformed 3 |
| TCP (`T-01`…`T-10`) | 10 | normal 2, malformed 5, ambiguous 3, huge 1 |
| Decoding (`V-01`…`V-09`) | 9 | normal 3, malformed 5, ambiguous 1 |
| Timing (`M-01`…`M-06`) | 6 | normal 2, malformed 2, ambiguous 2 |
| Input (`I-01`…`I-13`) | 13 | normal 6, malformed 4, ambiguous 1, huge 2, empty 2 |
| Properties (`P-01`…`P-08`) | 8 | normal 3, malformed 3, huge 1, empty 1 |
| CLI (`R-01`…`R-08`) | 8 | normal 6, malformed 1, empty 1 |
| **Total** | **100** | **malformed 45, normal 32, ambiguous 15, empty 4, huge 4** |

Every catalogue case is one test function whose docstring names its ID and bucket. The full
case-by-case table with inputs and expected codes is in the test files themselves; the bucket
column is repeated in the README's group table.

## 8. Test-suite design

### 8.1 Oracle independence

Three kinds of expected value, none taken from a run of the program:

1. **Published vectors** — CRC and LRC values from the specification and the planned vectors,
   re-derived by hand.
2. **Independent oracle** — `tests/oracle.py`, a bitwise CRC, LRC and frame constructors that
   import nothing from FrameWright; checked against the published vectors first.
3. **Hand-computed arithmetic** — register decoding checked against values written out longhand
   (for example 1.5f in ABCD and CDAB word orders), not against a second run of the code.

### 8.2 Properties

* **Round trip:** every accepted frame re-encodes to the identical bytes (`P-02`).
* **No uncaught exception:** arbitrary byte strings return a verdict (`P-01`, `P-06`).
* **Truncation lattice:** every strict prefix of a valid frame is rejected with a specific code
  (`P-03`).
* **Single-bit rejection:** flipping any one bit of representative frames yields `E_CRC` — every
  bit position (`C-08`, `P-06`).
* **Bounded memory:** streamed parsing keeps traced peak allocation under a documented ceiling
  (`P-07`), measured at 15.7 kB.
* **Determinism:** the same capture yields byte-identical JSON (`P-04`, `P-05`, `R-08`).

### 8.3 Red-team pass

`tests/redteam/` holds sessions per bucket: **empty** (zero-byte file, whitespace-only file,
missing path, directory), **malformed** (random bytes, a valid frame cut at every offset, two
fields corrupted at once), **huge** (generated capture, one very long line, length 300),
**ambiguous** (RTU bytes declared as TCP, hex without spaces, two frames with no gap, CRC byte
order swapped, ASCII frame as hex text).

### 8.4 Coverage and mutation evidence

Coverage is not shipped as a target: `pytest-cov` is not part of the offline stack, so instead
the suite enforces that every code in the diagnostic table fires on a sample and stays silent on
a clean capture (`tests/test_code_table.py`). Six manual mutants were applied to copies of the
repository (CRC polynomial, LRC sign, two quantity limits, unit range, CDAB word order); all six
were killed by the suite. The record is in `docs/EVIDENCE.md`.

### 8.5 Performance method

`tools/measure_perf.py` records wall time and memory for 10,000, 100,000 and 1,000,000 frames.
The README quotes only the measured numbers in `docs/EVIDENCE.md`.

## 9. Demo plan

An 85-second English 1080p screen presentation: (1) the bench scenario plays a device with two
injected faults — a CRC byte-order swap and a quantity above the limit — and writes a capture;
(2) `report` prints the verdict list; (3) `explain` shows the swapped-CRC frame with the hint;
(4) `check --map` shows decoded engineering values and the out-of-range finding; (5) `pytest -q`
shows the suite green; (6) the measured numbers and the repository layout close the walkthrough.
The scenario file and capture are committed, so a judge can re-run the same demo. The
presentation is built from the actual command output; no voice-over or caption claims anything
the screen does not show.

## 10. Risks and responses

| Risk | Response |
|---|---|
| Ambition creep | Won't list above is binding; scope is fixed |
| Tests that only check the happy path | 100 catalogued cases, 45 of them malformed; independent oracle; code-table test |
| Timing checks need timestamps | Skipped and reported as skipped, never silently passed |
| Map decode word-order errors | Hand-computed ABCD/CDAB vectors |
| Performance claim that does not hold | Measured first, quoted with command and machine |
| Secrets or local paths in the repository | Pattern scan of every shipped text file, recorded in `docs/EVIDENCE.md` |
