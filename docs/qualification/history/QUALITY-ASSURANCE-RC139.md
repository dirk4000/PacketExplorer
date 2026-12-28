# RC139 – final release-candidate review

Application HTML is identical to RC138 except build identifier. No new features or changes to protocol semantics, Lua or Wasmoon. The RC138 targeted test has not been independently confirmed by the owner report; it is included in the mandatory full run.

## One-command Windows acceptance
Extract into a new directory. Run tests/Run-Release-Qualification.cmd. Python and Node 22/24 are needed; existing installed Wireshark/tshark is needed for independent reference comparison. Standard Chromium setup and pinned W2UI fetch are unchanged. Only bundled synthetic captures are used. The tool does not upload or publish anything.

1. Complete uninstrumented Chromium regression, including live soak and actual W2UI.
2. On normal success: separate full instrumented Chromium run. Coverage is measured only for main page; workers/popups do not count. Timing from instrumented runs is not the normal performance qualification.
3. Independent tshark comparison on six bundled captures, even if a browser gate fails. Missing tshark is PENDING, not PASS.
4. A single combined report ZIP contains the distinct browser ZIPs, reference details and release-review.json. If a browser fails, the ZIP preserves evidence; no coverage rerun is forced.

Alternative: use tests/Run-Chromium-Tests.cmd --full --timeout 900 and a separate --coverage run; tests/Run-Reference-Tests.cmd. Existing exact-build evidence can be checked with tools/release_review.py --browser-report NORMAL.zip --coverage-report COVERAGE.zip --reference-dir REFERENCE_DIR. A PASS only verifies automated external evidence. Browser snapshots are remapped via actual Node AST coverage tool; coverage summary is not accepted on its own. Reference reports reconcile full corpus identities, frames, unsupported fields, differences and per-field totals. Reports are structural evidence, not signed attestations.

No public release is authorized by the script. Owner-approved MIT selection is known; copyright holder/distribution rights, third-party notices, representative hardware/live/WSS review, screenshots and publication approval remain manual. No further RC planned unless acceptance identifies a defect.

## Local evidence for this exact build
164/164 local qualification checks PASS. 149/149 instrumented Node commands PASS; whole application 53.0% statement entries, 48.4% function entries, 50.4% explicit branch arms, identical to RC138. New gate tested with synthetic positive/negative evidence; collector sequencing and nested ZIP verified using subprocess doubles for normal success and normal failure. No local real Chromium executable or tshark installed: both external browser runs and installed reference remain PENDING.
