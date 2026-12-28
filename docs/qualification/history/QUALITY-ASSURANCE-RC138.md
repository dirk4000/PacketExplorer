# RC138 – final open focused regression
Owner reports 9/10 RC137 focused browser commands passed; `lua-budget-browser.py` remains red. The exact RC137 failure log was not supplied, so its specific failed line is not independently confirmed.

Two concrete test defects were found by inspecting the source:
1. The CDN selector is inside a closed Advanced runtime options details element. The test now actually opens the panel before clicking.
2. The fake LuaFactory cannot produce the real synthetic UDP probe fields/ranges required by verifyWasmoonProbe. The test explicitly expects failure for the fake, and success with the authentic bundled JS/WASM uploaded as local files. It checks engine self-test state, active worker, source, status, and return to the previously selected IR budget. It prints named checkpoints or diagnostic state on failure.

The Node actual-Wasmoon test now exercises the real probe with local authentic bytes, a rejected fake, successful retry and cleanup. The browser test is not run locally because a usable Chromium executable is unavailable. No runtime, decoder, UI or filter changes except version identifiers. No optimization of Lua/WASM.

Focused retest: tests/Run-Chromium-Retest.cmd. After it passes, full uninstrumented Chromium suite, separate full coverage run, and installed tshark reference comparison. See CHROMIUM-TESTS-DE.md. Do not equate Node adapter coverage with real browser coverage.

## Exact-build local results
- 163/163 qualification checks PASS, including actual Wasmoon test and both RC137 regressions.
- 149/149 instrumented Node commands PASS. Conservative whole-application statement-entry coverage 53.0%, function entry 48.4%, explicit branch arms 50.4%; see COVERAGE-RC138.md and full JSON. RC136 statement coverage was 52.7%; denominator changed slightly in RC137 (workspace restore fix).
- Chromium actual browser still pending; independent tshark comparison PENDING because tshark is not installed here. See QUALIFICATION-RC138.json and REFERENCE-RC138.json.
