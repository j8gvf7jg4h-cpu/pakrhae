# REVIEW — five-perspective self review

FrameWright was reviewed from five standpoints after the build: the Precision rubric judge, a
hostile-input red-team judge, a code-quality reviewer, a first-time judge following the README
cold, and an event-compliance reviewer. Each section records what was examined, what was found,
what was fixed, and what risk remains. Measurements referenced here are in `docs/EVIDENCE.md`.

Self-assessment date: 2026-12-19 (KST), build window 2026-12-19 03:00 – 2026-12-22 03:00 KST.

---

## 1. Precision rubric judge

**Criteria:** Functionality 30%, Discipline Mastery 30%, Code Quality 20%, Innovation 20%.

| Criterion | Self-score | Evidence |
|---|---:|---|
| Functionality | 27 / 30 | README commands run from a fresh clone; `report`, `explain`, `check`, `replay`, `selftest` all work on the committed demo; exit codes 0/1/2 verified by `R-01`…`R-08`; handles all four hostile buckets without crashing |
| Discipline Mastery | 28 / 30 | 168 tests: 100 catalogued edge cases (45 malformed), independent bitwise oracle, full single-bit sweep, truncation lattice, 100,000-frame mutation sweep, 10 MB stream, code-table test over 34 codes, 6/6 mutants killed |
| Code Quality | 18 / 20 | clear seam (`FrameCodec`), shared PDU semantics, rule citations beside every code, comments explain *why* (CRC before function, strict resync, opt-in timing); ~3,760 lines of package code, ~1,970 lines of tests, no runtime dependencies |
| Innovation | 16 / 20 | diagnostic direction (field, byte offset, rule, validated repair hypothesis) rather than frame building; differential hypotheses (`swap_crc_bytes`, `crc_scope_excludes_address`, `crc_init_should_be_ffff`, `looks_like_rtu`, `looks_like_tcp`) produced only when the alternative validates |
| **Weighted total** | **89 / 100** | Self-assessment used as a scope gate, not a prediction of the judges' score |

**Findings**

* The rubric asks for "tests that cover the edge cases" and warns against "tests written to
  match whatever the code prints". Every expected value comes from the published vectors, from
  the independent oracle in `tests/oracle.py`, or from hand-written arithmetic; the oracle is
  checked against the specification vectors before other tests trust it.
* "Untested claims in the README" is a named loss. The README's measured numbers all point to
  `docs/EVIDENCE.md` and to the command that produced them; claims that cannot be tested are
  listed under "Edge cases not covered".
* Residual risk: no real plant capture exists. The demo capture is synthetic (produced by the
  committed replay scenario), and the README says so.

## 2. Hostile-input red-team judge

Acts as an unfriendly judge typing nonsense into the tool. Sessions in
`tests/redteam/test_redteam.py` and the catalogue files.

| Bucket | Probes tried | Outcome |
|---|---|---|
| Empty | zero-byte file, whitespace-only file, missing path, directory, missing subcommand | `E_EMPTY` with exit 1; `E_IO` / usage with exit 2; no traceback reaches the user |
| Malformed | 250 random byte streams, valid frame cut at every offset, two fields corrupted at once, ASCII with altered character, CRC over PDU only / init 0 / swapped, 8 zero bytes | every probe classified with a specific code; no uncaught exception; single-bit flips never accepted |
| Huge | 10 MB / 1.25 M frames, 1 MB hex line, generated 200 kB capture, 1 MB line hex text, MBAP length 300 | streamed; throughput ~80 k frames/s; traced peak memory 15.7 kB; deterministic |
| Ambiguous | RTU bytes as TCP, RTU frame declared TCP (`11 03 00 6B...`), hex without spaces, two frames with no gap, CRC word order reversed, 0x41 function without exception flag, exception flag on function 0 | classified with explicit finding and, where it applies, a validator-checked hint |

**Defects found during the red-team pass and fixed**

1. A frame whose CRC was computed over the PDU only (case C-04) was mistaken for a synchronisation
   loss because the sub-range `func+data+crc` is itself a CRC-valid byte sequence. Fixed: a
   resynchronisation target must now parse *without error* (`RtuCodec._valid_start`), so a reserved
   function code inside a damaged frame no longer triggers a false sync recovery.
2. A five-byte junk prefix whose second byte has the exception bit set was misread as an
   exception frame (`E_CRC` instead of `E_SYNC_LOSS`). Fixed: an exception frame whose CRC does
   not validate has no shape evidence left and is left to the generic recovery path.
3. A standalone response with swapped CRC bytes was split into an 8-byte guess plus a trailing
   byte. Fixed: a whole remaining response-shaped chunk is blamed as one frame
   (`defined resp_len`), so `E_CRC` covers the full 9 bytes.
4. Raw binary captures containing bytes that are not valid UTF-8 were refused with
   `E_INPUT_ENCODING` instead of being treated as raw binary. Fixed: non-UTF-8 input is binary
   per the format table; UTF-8 BOM, UTF-16 and invalid hex text remain explicit refusals.
5. Scaled register values showed floating noise (`999.9000000000001`). Fixed: scaled values are
   rounded to 9 decimals, subnormal magnitudes are preserved.

Residual risk: adversarial inputs beyond the tested classes are always possible; the property
that carries the design is that every byte is accounted for and every uncatalogued case still
produces a classified verdict rather than an exception.

## 3. Code-quality reviewer

**Examined:** module boundaries, naming, comments, dead code, dependency direction.

* Dependency direction matches the documented architecture: `model` and `integrity` import
  nothing from FrameWright; `capture` imports nothing from FrameWright; `codec` depends on
  `model`, `integrity` and the rule text in `diagnostics`; `diagnostics/engine.py` asks the codec
  registry by name; the CLI is a thin shell over the report model.
* Comments beside non-obvious rules state the reason (integrity precedes function codes, strict
  resync condition, why `E_BYTE_COUNT_MISMATCH` uses pairing, why timestamps are frame-start
  times, why the resync scan requires a clean frame).
* No third-party runtime import; no network call anywhere in the package; `tools/measure_perf.py`
  is the only script outside the package and is measurement only.
* `FrameWright` deliberately keeps `bench/` out of the diagnostic path; only the CLI imports it.
* Minor residue: `capture._line_col` is a small helper kept for readable error positions (used
  indirectly by message formatting); it is covered indirectly through the error-message tests.

**Verdict:** readable, conventional layout, reasons beside the rules that matter.

## 4. First-time judge following the README cold

**Procedure:** fresh `git clone` into an empty directory, then follow README §1 and §2 in order
without looking at the source.

| Step | Result |
|---|---|
| `python -m pytest -q` | 168 passed in 32.55 s, exit 0, no network (socket guard active) |
| `python -m framewright selftest` | 11/11 checks passed, exit 0 |
| `python -m framewright replay demo/plant_demo.json --out demo/plant_demo.hex` | exit 0, 18 frames written, byte-identical to committed capture (asserted by `tests/test_bench.py`) |
| `python -m framewright report demo/plant_demo.hex` | exit 1; 18 frames, 16 accepted, 2 errors; tables readable |
| `python -m framewright explain demo/plant_demo.hex --frame 7` | exit 1; field table, E_CRC, rule citation, hint `swap_crc_bytes` |
| `python -m framewright check demo/plant_demo.hex --map demo/plant_map.json` | exit 1; decoded engineering values and one `E_VALUE_RANGE` |

**Findings:** the README states both commands on its first screen, says which is the single test
command, and explains the exit codes so a judge is not surprised by exit 1 on the demo report
(the demo intentionally contains faults). README wording was checked for claims without a
command or test behind them.

## 5. Event-compliance reviewer

| Rule | Check | Status |
|---|---|---|
| R1 build window | first commit 2026-12-19 04:15:20 +0900; all file timestamps after 2026-12-19 03:00 KST | pass |
| R2 teams | solo entry, Park Hae Yong, Precision lane | pass |
| R3 language / dependencies | Python, runtime standard library only; tests need pytest only | pass |
| R5 Precision tests | single command in README (§2); suite runs from a clean checkout; edge cases named | pass |
| R6 repository contents | README names Precision, how to run, decisions, AI tools; demo video and gallery included | pass |
| R7 AI tools | factual disclosure paragraph in README §6 with the rule quoted; author statement that every part can be explained | pass |
| R8 deadline | submission is prepared before 2026-12-22 03:00 KST; no external form submission or push was performed by the build assistant | pass |
| No secrets / tokens | pattern scan: no passwords, keys, tokens, or private keys | pass |
| English throughout, no school name / phone / internal notes | Unicode and word scans of all shipped files | pass |
| Honest claims | every measured claim in README points to `docs/EVIDENCE.md`; untested areas listed in README §5 | pass |

### Honest weaknesses

| Weakness | Why it exists | Mitigation |
|---|---|---|
| No real plant capture | no hardware on the build machine; real captures may carry customer data | synthetic bench scenario committed and labelled as synthetic |
| Protocol breadth is one family | scope: one family done completely beats several half-done | codec seam is the documented extension point |
| Timing checks need timestamps | most captures lack them | skipped and reported as skipped |
| Single author | solo entry | the suite, independent oracle, mutation spot check and this review stand in for a second pair of eyes |
| Self-score is judgement | judging is human | presented as a scope gate, not a prediction |

---

**Overall gate:** weighted self-score 89/100 (above the 75 self-score floor); every acceptance gate
in the design is met: fresh clone passes with no network, demo numbers match evidence, every
diagnostic code has a firing and a silent test, README claims point to commands/tests, the four
hostile buckets are handled with readable messages and non-zero exits where appropriate, and the
README carries the AI-tool disclosure.
