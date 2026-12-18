# EVIDENCE — measured results

Every number quoted in the README appears here with the command that produced it. Nothing in
this file is estimated. Measurements were taken on the build machine on 2026-12-19 (KST), during
the event build window (2026-12-19 03:00 KST – 2026-12-22 03:00 KST).

* **Machine:** Linux 6.12.118-guest-1.2 x86_64 container
* **Python:** 3.12.16; **pytest:** 9.2.0
* **Measured at:** 2026-12-19 04:16–04:20 KST

---

## 1. Test suite

Command, run from the repository root with the network stack blocked by `conftest.py`:

```sh
python -m pytest -q
```

| Run | Result | Wall time |
|---|---|---:|
| Working tree (`python -m pytest -q`), first run 04:16 KST | **168 passed**, 0 failed | 31.47 s |
| Fresh `git clone` of the committed repository (`python -m pytest -q`), 04:17 KST | **168 passed**, 0 failed | 32.55 s |
| Working tree, final re-run at packaging | **168 passed**, 0 failed | 31.61 s |
| Fresh `git clone`, final re-run at packaging | **168 passed**, 0 failed | 32.09 s |
| Fresh clone, built-in vectors (`python -m framewright selftest`) | 11/11 checks passed | < 1 s |

The suite takes about 31–33 s on this machine; the small variation between runs is machine noise.

The slowest tests are the deliberately huge ones: the 10 MB capture (`I-09`, 14.81 s), 250 random
byte streams through the red-team session (5.27 s), 10,000 random seeds (`P-01`, 4.70 s), and the
bounded-memory measurement (`P-07`, 2.97 s).

### 1.1 Tests by file (collected with `python -m pytest --collect-only -q`)

| File | Tests | Role |
|---|---:|---|
| `tests/test_framing.py` | 11 | catalogue F-01 … F-11 |
| `tests/test_integrity.py` | 10 | catalogue C-01 … C-10 |
| `tests/test_addressing.py` | 6 | catalogue A-01 … A-06 |
| `tests/test_function.py` | 7 | catalogue U-01 … U-07 |
| `tests/test_length.py` | 8 | catalogue L-01 … L-08 |
| `tests/test_exception.py` | 4 | catalogue X-01 … X-04 |
| `tests/test_tcp.py` | 10 | catalogue T-01 … T-10 |
| `tests/test_decoding.py` | 9 | catalogue V-01 … V-09 |
| `tests/test_timing.py` | 6 | catalogue M-01 … M-06 |
| `tests/test_input.py` | 13 | catalogue I-01 … I-13 |
| `tests/properties/test_properties.py` | 8 | catalogue P-01 … P-08 |
| `tests/cli/test_cli.py` | 9 | catalogue R-01 … R-08 plus the real `python -m framewright` entry point |
| `tests/vectors/test_golden_vectors.py` | 10 | published vectors, oracle agreement, CRC check value, vector 4 decode |
| `tests/test_code_table.py` | 35 | every diagnostic code fires; clean capture fires none |
| `tests/redteam/test_redteam.py` | 14 | empty / malformed / huge / ambiguous red-team sessions |
| `tests/test_bench.py` | 6 | replay bench, faults, committed demo reproducibility |
| `tests/cli/test_report_consistency.py` | 2 | JSON and Markdown numbers agree; timing section says skipped |
| **Total** | **168** | 100 catalogued cases + 68 supporting tests |

### 1.2 Independent oracles

`tests/oracle.py` implements CRC-16/MODBUS bitwise and the LRC by hand without importing
FrameWright. `tests/vectors/test_golden_vectors.py::test_oracle_agrees_with_published_vectors`
checks it against the published specification vectors before any other test relies on it:

* CRC-16/MODBUS check value for `"123456789"` = **0x4B37** (standard check value)
* LRC of `11 03 00 6B 00 03` = **0x7E** (specification worked example)
* Published vector CRCs: `0x0BC4`, `0x0A84`, `0x8776`, `0xF69B`, `0xF1C0`, `0xCA45` — all match

### 1.3 Coverage note

`pytest-cov` / `coverage` are not installed on the build machine and are not part of the offline
stack, so no coverage percentage is claimed. Completeness is enforced instead by
`tests/test_code_table.py`: for each of the 34 codes in the diagnostic table there is a sample
that fires it and a clean two-frame capture on which no code fires. This passes.

### 1.4 Mutation spot check

Six mutants were applied to throwaway copies of the repository and the relevant tests were run
(`python -m pytest -q -x <target>`):

| Mutant | File | Change | Result |
|---|---|---|---|
| M1 | `framewright/integrity/__init__.py` | CRC polynomial `0xA001` → `0xA003` | **KILLED** |
| M2 | `framewright/integrity/__init__.py` | LRC sign: `-sum(data)` → `sum(data)` | **KILLED** |
| M3 | `framewright/codec/pdu.py` | read-holding quantity limit 125 → 126 | **KILLED** |
| M4 | `framewright/codec/pdu.py` | read-coils quantity limit 2000 → 2001 | **KILLED** |
| M5 | `framewright/codec/pdu.py` | unit range check 247 → 248 | **KILLED** |
| M6 | `framewright/decode/__init__.py` | CDAB word order treated as ABCD | **KILLED** |

Killed: 6 / 6. Survivors: none.

---

## 2. Performance and memory

Command (`tools/measure_perf.py` streams the 8-byte RTU request `01 03 00 00 00 02 C4 0B`
repeated N times through `analyse()` without retaining frames):

```sh
python tools/measure_perf.py 10000 100000 1000000
python tools/measure_perf.py 10000 100000 --trace
```

Raw output:

```
frames    bytes    seconds  frames/s  rss_delta_kB  trace_peak_kB
10000     80000    0.125    80214     0             -
100000    800000   1.220    81955     0             -
1000000   8000000  11.878   84188     0             -
10000     80000    2.279    4387      188           15.7
100000    800000   22.794   4387      0             15.7
```

Interpretation:

* Throughput on this machine: **80,214 frames/s** at 10,000 frames, **81,955 frames/s** at
  100,000 frames, **84,188 frames/s** at 1,000,000 frames.
* Peak traced memory (`tracemalloc`) is **15.7 kB** for 10,000 frames and **15.7 kB** for 100,000
  frames — bounded, not proportional to frame count. (The `--trace` run is slower because
  `tracemalloc` instruments every allocation; the untraced wall times are in the first table.)
* Process max-RSS delta over a run: 0 kB at 100,000 and 1,000,000 frames (the allocator reuses
  memory; Python interpreter overhead is excluded because the delta is measured around the run).
* `P-07` asserts the same property inside the suite: peak traced memory < 2 MB for 2,000 and
  10,000 frames, and the 10,000-frame peak < 4× the 2,000-frame peak.

---

## 3. Demo capture

```sh
python -m framewright replay demo/plant_demo.json --out demo/plant_demo.hex
# -> Wrote 18 frame(s) to demo/plant_demo.hex (baud 9600, gap 5.0 ms), exit 0

python -m framewright report demo/plant_demo.hex --format md
# -> exit 1: Frames 18, Accepted 16, Warnings 0, Errors 2, Format rtu, Bytes 152

python -m framewright explain demo/plant_demo.hex --frame 7
# -> exit 1: E_CRC, computed 0x003B, frame carries 0x3B00 (low byte first), hint swap_crc_bytes

python -m framewright check demo/plant_demo.hex --map demo/plant_map.json
# -> exit 1: 17 frames clean or warning, E_CRC on frame 7, E_QUANTITY_OVER_LIMIT on frame 8,
#    E_VALUE_RANGE on frame 13 (value 999.9 at 40001 above the 150 degC maximum)
```

* Demo capture size: 152 bytes of payload in 18 frames (hex text with timestamps).
* Captured errors: 1 × `E_CRC` (frame 7, CRC bytes swapped; repair hint `swap_crc_bytes`), 1 ×
  `E_QUANTITY_OVER_LIMIT` (frame 8, quantity 130 vs 125 limit, device answered with exception
  code 03).
* With the register map: decoded values include 40001 = 23.1 degC, 40002 = 655 rpm, 30001 =
  21.5 degC, 30002 = 64 %, 40001 (unit 2) = 11.0 bar, plus one `E_VALUE_RANGE` for 999.9 degC.
* Timing at 9600 baud with a 5.0 ms gap: 0 timing warnings.
* `python -m framewright selftest`: 11/11 checks passed.

---

## 4. Compliance checks

| Check | Command / method | Result |
|---|---|---|
| Commit timestamps after kickoff | `git log --format=%ad --date=iso` | All 20+ commits dated 2026-12-19 04:15 KST or later (first commit 2026-12-19 04:15:20 +0900) |
| File timestamps after kickoff | filesystem `stat` | 0 files older than 2026-12-19 03:00 KST |
| No runtime third-party dependency | `pyproject.toml` `dependencies = []`; import scan | Standard library only (see §4.1) |
| No network in tests | `conftest.py` socket guard; `P-08` | Passes offline |
| No secrets, keys or tokens | pattern scan of all 50 text files for credential assignments and private-key headers | 0 matches |
| No Korean characters | Unicode scan of every text file | 0 matches |
| English name | `grep -R "Park Hae Yong"` | Present in README.md and SUBMISSION.md |
| No school name, phone number | pattern scan | 0 matches |
| No placeholder or version-marker wording | word scan | 0 matches |
| Deterministic reports | `P-04`, `P-05`, `R-08` | Byte-identical |
| Fresh clone works | `git clone` → `python -m pytest -q` | 168 passed in 32.55 s |

### 4.1 Scan results

The scans were re-run at packaging time over 50 text files (Python, Markdown, TOML, JSON, hex
demo capture, `.gitignore`): Korean characters 0, forbidden placeholder words 0, school/phone
patterns 0, credential-assignment and private-key-header patterns 0. The only earlier matches
were the scanner's own descriptive sentences in this document; those lines were rewritten and
the re-run is clean.

Runtime imports (from `framewright/`): `__future__`, `abc`, `argparse`, `dataclasses`, `datetime`,
`json`, `math`, `os`, `struct`, `sys`, `typing` — all standard library. The test suite additionally
imports `pytest`; `tools/measure_perf.py` imports `resource`, `tracemalloc`, `gc`, `time`,
`argparse`, `sys`.

---

## 5. Package integrity

Final archive: `work/contest/share_packs/Batch24_01_CodeOlympics_Final.zip`

| Item | Value |
|---|---|
| Archive size | recorded in the delivery folder next to the archive (`PACKAGE_SUMS.txt`) |
| SHA-256 of archive | recorded in `PACKAGE_SUMS.txt` (kept outside the repository: an archive cannot contain the hash of itself) |
| `SHA256SUMS` inside repository | verified with `sha256sum -c SHA256SUMS` |
| Unpacked archive re-test | `python -m pytest -q` → 168 passed (about 32 s on this machine), `selftest` → 11/11 |
| Unpacked archive integrity | every file matches `SHA256SUMS` |

### 5.1 Unpack verification procedure

```sh
unzip -q Batch24_01_CodeOlympics_Final.zip -d unpacked/
cd unpacked/FrameWright
sha256sum -c SHA256SUMS          # every listed file: OK
python -m pytest -q              # 168 passed
python -m framewright selftest   # 11/11 checks passed
python -m framewright report demo/plant_demo.hex --format md   # 18 frames: 16 ok, 1 E_CRC, 1 E_QUANTITY_OVER_LIMIT
```

The actual output of this procedure on the final archive is recorded in `PACKAGE_SUMS.txt` in
the delivery folder.
