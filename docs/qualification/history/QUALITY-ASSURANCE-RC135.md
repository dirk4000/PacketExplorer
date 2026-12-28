# RC135 quality assurance: measured coverage
Application logic unchanged from RC134, apart from version identifiers.

## Reproduce the local measurement
Requires Node 22/24 with the bundled Acorn parser available through `--expose-internals`. A missing parser is an error, not a silently reduced denominator.

```sh
python tools/measure_coverage.py --out coverage-local --jobs 4
```
The runner instruments every Node regression command declared in the main workflow with V8 precise coverage. It is separate from the ordinary qualification, because coverage may alter timings. All source sections of the actual build are parsed to identify the denominator. The unexecuted sections and unmapped points count as missed. Exact complete source sections and unique verbatim lines can be mapped even when tests evaluate excerpts or wrap them in Functions. Duplicate/ambiguous lines are not credited. V8 nested zero-count ranges override enclosing executed ranges. A self-test checks both called/uncalled and taken/untaken paths on actual V8 data.

The metrics are AST statement start, function body entry and explicit branch-arm start. Explicit arms include if/else, conditional expressions, evaluated right sides of logical expressions, nonempty switch cases and catch bodies; **not** all implicit false paths, optional chaining or Istanbul-style instrumented branches. Point-entry execution is not correctness, nor proof that every expression inside a statement completed. Mapping only exact source may undercount extracted or transformed code. Embedded third-party Wasmoon JS/WASM, HTML/CSS and tests are not included. Section denominators include all app JS, including UI code not executed by Node. Area rows in the report include only selected named function families, not comprehensive partitions. Source line numbers in the gap inventory are section-relative. Anonymous nested functions can share parent names.

Reference output: COVERAGE-RC135.md and COVERAGE-RC135.json (full missed-function inventory). No arbitrary 80%-95% threshold is marked reached on partial evidence.

## External browser measurement
`tests/Run-Chromium-Tests.cmd --full --coverage --timeout 900` optionally collects actual CDP coverage in Chromium main test pages. Node.js is required alongside Python/Playwright. Popup/worker coverage is not collected; navigation scripts that are no longer available are not credited. Run the normal uninstrumented suite separately for functional/timing evidence. The browser collection has not been executed locally because the Chromium binary is unavailable. Coverage snapshots contain only compressed per-source hit/observed data and hashes, not raw code or captures.

## Independent comparison
The core raw-wire oracle now scans all 95 bundled captures (including ZIP members), comparing physical header values and offsets, checking span bounds and metadata. 379,641 value/span pairs, 0 discrepancies; 85 captures had supported scalar wire fields. Ten captures had no applicable scalar header in the oracle's scope. Arbitrary application bodies, encrypted values and reassembled virtual row ownership are not independently validated by this oracle. Actual installed tshark comparison remains separate: `tests/Run-Reference-Tests.cmd` or `python tools/reference_corpus.py --out reference-results --tshark PATH`. Missing/incomplete external reference is not a PASS.

## Release gate
Local coverage indicates gaps, not a successful release threshold. Browser evidence, actual tshark comparison, independent validation beyond the existing oracle, and long-duration/live target acceptance remain open. No new features.
