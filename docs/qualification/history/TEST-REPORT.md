# RC139 – final candidate qualification

See [qualification guide](QUALITY-ASSURANCE-RC139.md). Full exact-build normal/instrumented Chromium results and independent installed tshark comparison required; previous observations remain historical.

# RC138 – final open Lua browser regression

Owner reports 9/10 focused RC137 runs passed; exact Lua failure traceback not supplied. RC138 confirms two test harness issues from source and verifies actual local Wasmoon assets with real WASM in a Node worker adapter; actual Chromium results pending.

# RC137 – regression repair

See [RC137 case analysis](QUALITY-ASSURANCE-RC137.md). Full externally executed Chromium report is still required; local adapter tests do not imply a browser pass.

# RC136 – fault injection and stress

New local coverage: 20 storage/export scenarios, 1,277 capture prefixes checked through both file readers and receive buffer, 48 malformed complete structures rejected, 28 invalid filter/config cases, 300 filter cycles, 96 TCP permutations, 120,000 default stress frames and one million extended frames. Exact coverage and delta: COVERAGE-RC136.md and COVERAGE-COMPARISON-RC136.md. Browser/tshark execution pending locally.

# RC135 – measured local coverage

The full Node suite was run with V8 coverage separately from uninstrumented qualification. See COVERAGE-RC135.md / COVERAGE-RC135.json and QUALITY-ASSURANCE-RC135.md for actual counts, mapping limitations and gaps. Wire oracle: 95 captures, 42,601 frames and 379,641 independent wire value/span comparisons, 0 issues; actual tshark and Chromium still pending.

# RC134 – Expanded QA

Local: 95 captures, 42,601 frames, 14 filters twice, 1,192,828 frame-result comparisons, 1,995 warm-cache hits, 278 sampled original frames exported and reimported, 6,144 exact row-correlation checks. Real Chromium not executed locally. See QUALIFICATION-RC134.json and [quality assurance](QUALITY-ASSURANCE-RC134.md).

# RC133 quality qualification

Local corpus: 95 shipped captures (including archived demo captures and test fixtures), 42,601 decoded frames, 35 native protocol labels. 1,256 selected physical frames × eight display-setting combinations, 10,048 detail views and searches, 504,464 compared fields, 379,080 checked byte ranges. Deliberate caught detail failure detected. Baseline records existing decoder histograms, not independent wire-protocol certification. Actual Chromium/W2UI corpus, virtual-message selection, and full real-runtime qualification remain pending locally. See QUALIFICATION-RC133.json and [quality assurance](QUALITY-ASSURANCE-RC133.md).

# RC132 validation

RC131 reproduced the reported error on frame 1 of the original bundled TRDP Analysis Demo: Packet unreadable (undefined startsWith). RC132 passes the native production selectPacket, setDetailGroups, renderDetails and detail search with a grid double on all 49 complete PD frames × 4 SDU/reference settings. Exact PDU alias/native byte ranges checked. Additional actual-W2UI browser test uses the same archived demo with XML plugin. No executable Chromium locally; browser acceptance pending. See QUALIFICATION-RC132.json.

# RC131 validation

User observed missing TRDP in Protocol fields when SDU rows were enabled; disabling them restored the native tree. The correction retains parent context generally, not only TRDP. New Node regression uses the real synthetic TRDP capture and exercises virtual parent fields, multiple plugin ownership, exact byte ranges and OPC UA sibling isolation. The existing real-W2UI SDU browser regression now includes a native TRDP + plugin SDU case. See `QUALIFICATION-RC131.json`. Actual Chromium execution remains pending.

# v0.13.0 staging validation

- RC130: 142/142 local checks; user reported green external testing on 2026-12-22. The exact RC130 external report ZIP was not supplied, so its counts/digests have not been independently verified.
- v0.13.0 has a new HTML hash due to the version identifier. Its own local qualification report is `QUALIFICATION-v0.13.0.json`. Obtain the exact-build Chromium report before publishing.
- No real-browser screenshots were generated locally: this environment lacks a working Chromium executable.

# RC130 validation

- RC128 Windows Chromium report: 28/29 passed, 1 assertion failure, no timeout. The failed test did not reach the Lua cache assertions. Standard native TCP desegmentation is supported by Wasmoon since RC87; the test's old rejection assertion is no longer applicable.
- RC130 separates the Compiled IR cache/reassembly check from Wasmoon switching, retaining the dedicated actual-Wasmoon test in the quick suite. No decoder or runtime algorithm change.
- Local qualification is recorded in `QUALIFICATION-RC130.json`; exact RC130 external Chromium acceptance remains pending. The local environment does not provide a working Chromium executable.

# RC129 validation

- All 142 local qualification checks passed: 135 Node workflow commands, app-module and Python syntax, two native Lua 5.4 tests, release ZIP/report integrity test, GitHub Pages review build and link/content validation. The complete results and exact application/test-suite identity are in `QUALIFICATION-RC129.json`.
- Lua replay pressure: 51 passes x 256 actual Lua IR messages; 3,200 warm hits, bounded cache/no evictions, exact outputs, invalidation of pending async results after reset and configured six-way budget. Existing 1,000-cycle raw receive/commit test and all RC128 engine tests remain green.
- Pages review: 34 documentation pages, 1,154 local links, byte-exact analyzer and demo capture, two graph exports and Pages metadata. Three previously missing historical reports were restored to the explicit allowlist. No site publication performed.
- RC126 passed the user's external test. No complete RC129 Chromium report is available. Local Chromium execution is unavailable; actual browser/target-hardware, independent reference, dependency and owner license checks remain open. No performance certification or public release authorization.

# RC128 validation

- All 134 Node workflow commands passed on final source. Application module, updated Python browser gates and runner pass syntax checks.
- New Lua cache test uses unmodified Lua source, validates exact byte and exposed metadata identity, output/detail mutation isolation, hash collision verification, disabled cache, destination-port precedence, excluded native desegment, errors/empty results, and six-way exact total budget. Actual declared-length TCP PCAP yields five decoded PDUs and five cache hits.
- Existing production reconstructed-event harness proves three IR UDP/IP and one real embedded Wasmoon IP cache hits on repeated reanalysis, with exact fields, message-owned comments/Expert Info, unchanged output and unchanged Wasmoon TCP path. JS and Wasmoon compatibility tests remain green.
- Diagnostics test verifies separate rejected/decoded/error/pending counts and overlapping routes. Updated native diagnostic browser assertion uses the new rejected counter rather than errors. Diagnostics export schema version 2 documents the intentional semantic change.
- Chromium gate checks actual settings opt-in and unchanged Lua source. No working local Chromium executable; actual browser/target-hardware run and throughput measurement remain pending.

# RC127 validation

- All 133 Node workflow commands passed on final source. Application module and updated Python Chromium gate pass syntax checks.
- New production bitmap test covers exact reconstructed TCP and IP message matches, warmed physical bitmap isolation, positive and negated typed predicates, and missing application fields on sibling rows. Real OPC UA PCAP: four wire PDUs, three containing `99`; the other PDU completing in frame 4 is excluded.
- Production navigation path verifies virtual-only frame jump, context creation and exact virtual record restoration; concurrent physical SDU detail requests on one frame cannot overwrite the newer selection. Existing row-type, SDU scope, live replay and frame navigation regression tests remain green.
- Extended actual-W2UI row-type Chromium gate includes the real-PCAP raw query and selection restoration. No working local Chromium executable; actual browser/target-hardware run remains pending.

# RC126 validation

- All 132 Node workflow commands passed, including new resource management and live-replay fixture checks. Application module and modified Python Chromium gates pass syntax checks.
- Resource tests cover 10/20/40 MiB replay partitions, transaction work accounting, near-limit warnings, raw-reader release/reload, cache release, bitmap replacement, and capture view reference reset.
- Production live PCAP integration checks 64 TCP and 64 DNS flows, duplicate/overlap changes, late native DNS response correlation and full-reference parity with both 2,048 and 16-entry TCP cache capacities.
- RC125 external Windows Chromium report: 26/28 browser tests passed; the two failing TCP gate variants used an invalid transaction expectation for unverified midstream OPC UA. RC126 replaces the assertion fixture with DNS; unverified OPC UA policy remains unchanged.
- RC126 Chromium execution pending: local wrapper lacks the browser executable. Actual UI interaction, real browser heap and long-capture target hardware performance still need external qualification.

# RC125 validation

- All 130 Node workflow commands passed.
- New 50-pass cache stress across four cache classes with 256 unique items/64-entry limit: classic TCP LRU zero warm hits; protected live scans 64 warm hits/pass, exact output, bounded admission, correct retirement, abort preservation, changed descriptors and reset. Native TCP PDU hit path separately verified.
- Production split-TCP JS fixture, cache limited to two entries for four messages: two hits on second live analysis, six total decodes, zero evictions, complete-field parity.
- 1,000 simulated live receive/commit cycles with split messages and 32,000 records, byte-exact export and raw range, raw post-commit block bound and empty checkpoint queue.
- Browser gate adds a 16-entry cache for 64 TCP directions on real WebSocket/W2UI. Python syntax checked; local Chromium executable unavailable, so external execution remains pending. No claim of measured browser heap or end-to-end throughput.

# RC124 validation

- All 129 Node workflow commands passed.
- New RC124 test covers explicit opt-in, unchanged and different bytes, exact metadata, forced hash collisions, isolated array outputs, SDUs, columns, comments and Expert Info, project reload/reset, instrumentation bypass, rejection/error, backing slice, mutated input rejection, LRU/budget and native desegment exclusion.
- Actual production TCP PDU reindex with four eligible messages: four hits, no additional decode calls, full-field and static parity. Extended reconstructed event gate: three UDP/IP hits, no additional decode calls, unchanged message-owned comments/Expert Info, Lua IR and Wasmoon behavior unchanged.
- Chromium JS browser test extended with an opt-in live-mode reindex of the real split-TCP fixture. Local Chromium wrapper lacks executable; external browser acceptance pending.

# RC123 validation

- All 128 Node workflow commands passed.
- New incremental transaction test compares results with the unmodified full matcher through 150 deterministic randomized update passes, late replies, FIFO ambiguity, missing/changed events, timestamp ties, capture isolation, multicast duplicate replies and unicast collision, custom rule fallback and memory bounds. 2,000-event prefix reused with only one appended event matched.
- Existing production live PCAP append harness extended to include actual transaction index, current message/frame bindings and full-reference equality; a repeated live pass matches zero events.
- Existing real-WebSocket Chromium gate extended with transaction reference parity and unchanged-flow reuse assertions; Chromium executable unavailable locally, external acceptance pending. No claim of browser throughput gain.

# RC122 validation

- All 127 Node workflow commands passed. New native replay test passed for 17 directions / 58 PDUs covering OPC UA, S7comm, TLS, Modbus, DNS, MQTT, SOME/IP. Cold/warm equality, byte and nested result mutation isolation, changed sequence signatures, route mismatch, bounded cache admission and custom-route exclusion verified.
- Existing TCP worker adapter verifies native replay from a real capture, with exact parity against independently reconstructed wire bytes.
- Extended Chromium real-WebSocket gate asserts at least 63 native PDU replay hits for 64 streams after each duplicate/conflict append. Chromium executable unavailable locally; external browser acceptance pending.

# RC121 validation

- All 126 Node workflow commands passed; actual OPC UA fixture tests verify cold/warm exact service and SDU values, source/request identity, policy gates, changed and malformed bodies, forced hash collisions, independent copies, LRU/budget and large array fields. Production live append test confirms four warm service hits with zero additional service decodes.
- Browser gate extends the existing real WebSocket TCP replay case: 64 identical four-message streams, one duplicate then an overlap conflict. Only four native UA service decodes expected; later unchanged message bodies must reuse decoded data.
- Browser executable is unavailable locally; external retest required. No claim of end-to-end throughput improvement.

# RC120 validation

- All 125 Node workflow commands passed (124 initial passes; the diagnostic startup harness matched the old function signature and passed after updating its extraction prefix). New test rerun with actual live PCAP append/deferred catch-up, full service/stream parity, separate capture, IP fallback and reset, plus mixed TCP/UDP 100,000+100 synthetic frames.
- Browser replay gate extended to assert append work counts; native Chromium executable unavailable locally, external retest required. Prior RC119/118/117 external acceptance remains pending.
- No end-to-end browser throughput claim. Exact work counts and projection parity are the regression gates.

# RC119 validation

External report 20261221-220354: exact RC116 HTML SHA-256 55ea4c0cafb6a962918b5b5ec6b8d145ac0a067a8aadf0059cf5f114ff4116db. Windows Chromium report 25/26 passed, 4/4 setup passed, no timeout. The row-filter test expected only 4 service PDUs plus 7 SDUs, but returned all 4 additional wire TCP PDUs. Corrected the oracle. Independently reproduced a real missing-NodeID fallback from wire chunk to completion frame and corrected OPC UA field and raw Variant-byte ownership.

Local: 124/124 Node workflow commands passed; expanded actual PCAP and legacy render regressions rerun successfully on final source. Exact expected results include eight PDU rows, seven SDU rows and only the matching service/SDU for combined NodeID and value filters. Local Chromium executable still unavailable; RC119 browser acceptance pending. Report is not evidence that RC117 or RC118 were tested.

# RC118 validation

- All 124 Node workflow commands passed. New TCP replay test rerun with exact cold worker vs warm main PDU offset, length, source spans, frames, fields, info and payload parity on actual OPC UA capture.
- Synthetic direction tests verify unchanged/reverse append, changed internal sequence, late gap completion, conflict invalidation, distinct reader identity, IP bypass, LRU/budget and in-flight reset. 1,000-flow warm test: zero reader calls; one changed direction: three reads.
- Real WebSocket/W2UI test prepared with 64 independent OPC UA TCP flows, duplicate/overlap conflict and exact message counts; local Chromium executable missing, external validation outstanding.
- RC117 row-filter tests remain green; RC115 and RC117 external Windows tests still outstanding.

# RC117 validation

- All 123 Node workflow cases passed on the updated source, including the row-type regression with all PDU/SDU visibility combinations and scoped NodeID/value checks.
- Updated the Chromium/W2UI row-type test to assert the ordinary/virtual-filter intersection in SDU-only mode and to exercise the actual toolbar toggle while the typed filter is active. The Chromium binary is still unavailable locally; the browser test requires external execution.
- RC114 accepted externally. RC115/RC116/RC117 browser validation can be completed in this build.

# RC116 validation

- All 123 Node workflow cases passed (111 initial passes and 12 legacy renderer cases rerun after guarding the optional row-filter state). The new test was rerun on final source, including production renderPage with a mock grid, OPC UA fixture, named filters, raw Variant bytes, and physical plugin SDUs.
- RC114: externally confirmed by user. RC115: external validation deferred to RC116.
- Actual Chromium/W2UI RC116 test added to the Windows runner; local browser launch blocked because the installed Chromium wrapper points to a missing executable. No local browser pass claimed.
- Type filters affect main grid row membership; other capture analysis, pagination and exports continue to operate on unique physical backing frames.

# RC115 validation

- All 122 Node workflow commands passed on final source. Existing PCAPNG interface and actual live append, SDU, plugins and filter regressions retained.
- Real RC111 IPv4/IPv6 PCAP: every physical prefix matched full reassembly (complete/incomplete, overlap/conflict, invalid alignment, atomic IPv6). New synthetic 10,000-group fixture: late completion, timeout, same ID reuse, conflict, no-fragment append, repeated/overlapping cursor fallback; field projection parity checked after fallback.
- Byte-cache tests: immutable clones, fresh decoding, identity change, weighted budget/entry eviction, clear/reset and in-flight clear race. At 4,096 completed datagrams repeated read: 12,288 to zero CaptureReader calls; 55.3 to 28.0 ms; ~1.20 MiB estimated retained bytes.
- Isolated stage test with 10,000 complete groups and a late fragment: full analyzer replay 30,003 reader calls / 312.8 ms, incremental 3 calls / 4.1 ms. No-fragment append: zero fragment reads. TCP synthetic A/B against RC114, 100,000 zero-payload ACKs plus SYN and one data segment: 100,002 to 1 reader call, 86.1 to 15.1 ms median over five runs.
- Existing one-million-record PCAP live ingestion stress passed (~98.7 MB, 123 batches, max 8,192 records/batch, peak receive blocks 2 MiB, SHA-256 exact). This is capture ingestion/reader, not one million decoded application messages or browser heap.
- JavaScript module and Python browser script syntax check. New actual WebSocket/W2UI benchmark prepared but local Chromium executable missing. Targeted external RC114 and RC115 browser tests remain open. No claims about end-to-end live load factor; unified application/transactions still globally rebuilt.

# RC114 validation

- RC113 exact-build external Chromium report (Windows 11): 23/25 browser commands passed, 4/4 setup passed, no timeout/error/not-run. New RC113 WebSocket/W2UI scenario passed. RC112 IPv4 test passed; IPv6 failed at incorrect minimum-number-of-fragments assertion, before executing the remaining IPv6 filter assertions. File-origin W2UI smoke failed because the attempted draft input remained `tcp.stream == 0`, before setReference; localhost smoke passed.
- RC114: all 120 Node workflow commands passed, including production modal focus handoff with DOM adapter and exact source-span oracle for both IPv4/IPv6. Module/Python syntax checked; Chromium runner selects both origin variants and combined-layer test. Focus fix is a proposed remedy, not a confirmed root cause. Actual browser retest still required; local Chromium binary absent.
- External existing synthetic 100k-packet performance test passed (~435 ms reported load on user's PC); this is not a large-PCAP or long-duration live-reassembly benchmark. No performance changes in RC114.

# RC113 validation

- All 119 Node workflow commands passed. New production addCaptures/indexIPReassembly/indexUnified integration uses real File/Blob-backed PCAP snapshots: 4, 7, 8, 9, 10 and 11 physical frames. Verified deferred snapshot visibility, OPC UA gap recovery, late IP fragment completion, exact PDU and body bytes, selection identity across renumbering, duplicate retransmission exclusion and contradictory overlap invalidation (no PDU/SDU hits or stale message IDs).
- Same capture tuple in a separate file remained independently decodable after conflict; PCAPNG fixture with 19 physical frames and two interfaces produced two distinct streams and eight OPC UA messages, with no cross-interface fragment assembly.
- Verified fixture generator deterministic by SHA-256 comparison, JS module and Python script syntax.
- Real WebSocket + W2UI integration script prepared; actual local Chromium binary is missing, so not run here. RC111–RC113 external browser acceptance remains outstanding.
- The current implementation retains the last analyzed snapshot during adaptive deferral (explicitly indicated); late data is incorporated during the next analysis pass. Reanalysis still rebuilds unified state, not per-flow incremental analysis. Performance and long-duration profiling are follow-up gates.

# RC112 validation

- All 118 Node workflow commands passed on RC112. Extended targeted assertions for raw Variant + TCP port also passed. HTML module and new Python scripts syntax checked.
- Actual PCAP integration: VLAN-tagged IPv4 and IPv6 with two fragmented and two ordinary TCP segments each. Both reconstruct one correct TCP stream, four OPC UA PDUs and four application messages. Identical IPv4 overlap, IPv6 destination-options header after fragment header and incomplete datagram exclusion verified.
- Byte oracle uses original complete TCP messages from RC105. Each physical source span is checked against capture bytes; each reconstructed body is verified byte for byte. OPC UA physical span projection, same-SDU filter (including TCP destination port and raw Value bytes), sibling exclusion and deterministic reindex parity verified.
- Existing fragment and transport regression suites retained. No actual Chromium execution locally: system launcher has no executable binary. New real-W2UI browser scenario is included in Windows runner and workflow; acceptance of RC111/RC112 browser changes is outstanding.
- Scope: exact sources for TCP PDUs and plaintext OPC UA bodies, not all higher-layer protocols or decrypted/transformed bytes. Port context is scoped to reconstructed rows; raw IP fragment header fields remain unchanged.

# RC111 validation

- New 36-frame actual PCAP: deterministic generation, wire-level decode, TCP reassembly with wraparound and out-of-order packets, exact bytes and payload offsets for fixed framing and synchronous/asynchronous native desegment, one-byte gap and conflict rejection. IPv4 and IPv6 reconstruction, missing fragment, identical/conflicting overlap, invalid non-final length and atomic IPv6 verified.
- Node workflow: all 117 commands passed after updating the fixed fixture-inventory assertion (first run 116/117; the formerly failing independent wire check passed on rerun: 22 fixtures, 467 frames, 2,828 independent comparisons, zero wire mismatches; 13,661 existing truncation decodes). Includes segmented OPC UA SDU and nested JS/Lua SDU tests.
- HTML module syntax checked. Actual Chromium execution not possible here: system launcher exists but its Chromium binary is missing. RC110 targeted external test reported passed by user. RC111 real browser acceptance remains open.
- Limits: raw conflicting streams remain inspectable, with warning; no application PDU decoded from a direction with a known conflict. Generic framing stops at a gap; OPC UA can recover a validated boundary in a new contiguous island. Exact PDU source spans refer to contributing TCP payloads, not arbitrary IP fragment offsets. No claim of exhaustive TCP/IP protocol coverage.

# RC110 validation

- All 116 Node workflow commands passed, including the disclosure mousedown guard. Module and Python test syntax verified.
- RC109 external reports on exact same HTML: 22/23 standard suite, 2/2 focused SDU cases, and 100k/300k real W2UI SDU performance PASS. The single standard failure was scrollTop > 1000 after expanding a tree. Actual scroll/focus values unavailable in the failure report; proposed cause remains unconfirmed.
- RC110 prevents W2UI mousedown handling on disclosure controls, disables browser scroll anchoring in the detail grid, and synchronizes scroll restoration. The actual Chromium rerun is still needed; use tests/Run-Chromium-Tests.cmd --test detail-ui. No change to SDU filtering or reassembly.
- See PERFORMANCE.md for external benchmark results and ../../../tests/results/rc109-external-summary.txt for report summary.

# RC109 validation

- All 115 Node workflow invocations passed; targeted Lua SDU legacy index regression verifies repeated values, scoped/flat filter parity, no-detail and detail consistency, module opt-in, unmarked legacy behavior, JS worker import.
- RC108 external Chromium report exact HTML match: 22/23 standard tests and 4/4 setup. The only failure lacks actual prefix/field values; independent IR reproduction establishes a defect consistent with it in RC107 and RC108. RC109 browser test has improved diagnostics.
- The focused real browser rerun remains pending (local Chromium executable unavailable). The separate 100k/300k SDU benchmark did not run in the RC108 report.
- No broad reassembly implementation change in this corrective build.

# RC108 validation

- All 114 Node workflow invocations passed, including compact/legacy parity, scope eviction/redecode, pure SDU result bitmap invalidation, mixed/raw bypass, nested OPC UA exact byte range and previous Lua/JS/WASM, reassembly and live filtering tests.
- Final module and Python script syntax checked.
- Synthetic A/B measurements: 300,000 frames / 600,000 SDUs; heap delta after first query 865.14 → 174.54 MiB. First correlated full scan 2761 → 1818 ms. Different high-cardinality queries and repeated uncached full scans are slower (memory trade-off); UI exact repeated pure SDU queries reuse bounded result bitmaps.
- Nested OPC UA 1000 monitored items: 1825 → 93 ms, exact byte ranges and correlated raw queries verified.
- RC107 external Chromium tests reported green by the user.
- RC108 real Chromium/W2UI execution attempted, blocked by missing local Chromium executable. Browser UI, load and process-heap measurement pending external acceptance.
- Run tests/Run-Chromium-Tests.cmd --test sdu-performance-rc108 --timeout 1200 and functional SDU tests; see PERFORMANCE.md and CHROMIUM-TESTS-DE.md. Single-run Node synthetic results are not timings for real capture import.

# RC107 validation

- All 111 Node workflow invocations passed, including nested PublishResponse, same-SDU filter isolation, legacy flat behavior, JS worker column data, compiled Lua IR, genuine Wasmoon WASM and existing live append / bitmap regressions.
- Module JavaScript syntax and RC107 browser Python syntax verified.
- User reported the RC106 Clipboard test successful.
- Actual RC107 Chromium/W2UI execution is pending: the installed Chromium launcher has no browser executable in this environment. No claim of browser acceptance or a measured performance delta on real captures.
- External focused command: tests/Run-Chromium-Tests.cmd --test sdu-rc107 --test opcua-sdu

# RC106 validation

- All 110 Node workflow invocations passed, including the new copy-shortcut ownership test.
- JavaScript module syntax and changed Python test syntax verified.
- RC105 external report is verified against the RC105 index SHA-256; 21/22 browser tests passed. The sole failure was a wait for actual Ctrl+C data. The report lacks actual clipboard text and focus target, so the delayed-focus diagnosis is a plausible cause, not confirmed.
- RC106 local browser execution unavailable (Chromium executable absent); run the focused external test and return report. See ../../../tests/results/rc105-external-summary.txt.

# RC105 validation

- All 109 Node workflow commands passed (including new SDU fixture, old Lua/JS, reassembly and copy model tests).
- Syntax validation: module JS and modified Python tools/tests.
- External RC104 results: 19/21 passed, two failed: see ../../../tests/results/rc104-external-summary.txt.
- Focused Chromium/W2UI tests were prepared, but not executed successfully in this environment: Chromium executable missing; Playwright browser download blocked. External acceptance pending. Do not treat Node tests as actual Chromium UI acceptance.
- Run tests/Run-Chromium-Tests.cmd --test w2ui-real --test detail-ui --test opcua-sdu or the full standard suite (22 test commands).

# RC104 validation

- All 108 Node workflow regression commands passed on the final Lua implementation. Tests cover implicit globals in helpers, nested branches, loops, multiple assignment, repeated and out-of-order packet decoding, exception cleanup, file isolation, frozen persistent state, source-line warnings and debugger Watch.
- Existing genuine Wasmoon WASM and compiled IR regression tests passed. Wasmoon runtime semantics are unchanged.
- The focused real Chromium editor test now verifies Warning severity, line jump and successful Apply. Local Chromium executable unavailable; external UI acceptance pending.
- Source conversion retains conservative unsupported-case diagnostics. Persistent global behavior is available through Wasmoon, not Compiled IR.

# RC103 validation

- All 107 Node workflow commands passed, including exact grid-record identity / renderer separation, complete native onCopy serialization for arrays, typed binary and multi-selection, stale Settings close event, real UA value and byte highlights.
- RC102 external report: 17/21 Chromium commands passed, four failed. See `../../../tests/results/rc102-external-summary.txt`.
- Lua Watch selector and detail scroll test updated; Settings late-close race corrected. New real W2UI assertions cover full raw record, native grid copy and Ctrl+C. Chromium is not executable in this local environment; RC103 real browser verification remains pending.
- Focused retest: `tests/Run-Chromium-Tests.cmd --test lua-watch --test opcua-password --test detail-ui --test plugin-editor`.
- Decoder completeness remains subject to capture bounds, encryption and supported protocols; no fabricated data.

# RC102 validation

- All 106 Node regression commands passed, including two updated older test adapters on retest (dialog count and local trust state). Initial and retest output is retained in `../../../tests/results/rc102-regression.txt`.
- Real bundled Wasmoon/Lua 5.4 WASM probe, native TCP, worker adapter/debug tests passed as part of the Node suite. Module syntax and Python compilation checked.
- New real Chromium/W2UI scenario: plugin Source, Lua error line jump, rejected invalid Apply, same plugin ID on valid Apply, JS syntax without execution, persistence/independence and revocation of trust. Actual browser execution is pending: the local Chromium launcher lacks its executable.
- New focused test: `tests/Run-Chromium-Tests.cmd --test plugin-editor --test mobile-dialogs`. Full quick suite now has 21 commands.

# RC101 validation

- All 105 Node workflow invocations passed; [regression report](../../../tests/results/rc101-regression.txt). New synthetic OPC UA fixture: 1000-byte ByteString distributed over three physical TCP frames and two UA chunks, a fourth frame with a header-only false positive. Actual controller verifies exact physical intersections totaling 1000 bytes, full reconstructed range, complete clipboard, bounded preview, scoped byte searches and scroll-position preservation.
- Tests use deterministic PCAP and production functions; no user capture has been received in this turn. Real W2UI detail browser test extended for scroll anchor with and without regex, and actual fragmented-across-TCP/chunk ByteString selection/copy. Raw-filter browser fixture checks the false positive exclusion. Python syntax checked.
- Local Chromium executable not available (launcher fails with /usr/lib/chromium/chromium not found). Actual new browser tests remain pending. User reports RC100 mobile retest passed; this alone does not validate new RC101 code.
- Physical IP-fragment byte mapping remains unsupported here; application message highlighting remains available. No invented offset for non-captured/implicit bytes.

# RC100 external Chromium retest (20 December 2026)

- 19/20 standard browser tests passed, 4/4 setup steps, zero timeouts and no skipped tests. The external report application SHA-256 matches the unchanged RC100 index.html byte for byte. [Sanitized report summary](../../../tests/results/rc100-external-summary.txt).
- All three mobile viewport layout checks (38 dialogs each), Settings and Help passed. The assertion at first byte selection failed before the resize sequence because the first visible non-layer row is a matching protocol parent. The correct parent span is 28–30; the leaf dbgproto.value span is 28–29.
- Reproduced using the exact test capture, Lua plugin, and production detail selection and search helpers. Added `tests/mobile-detail-rc100.mjs`, which passes. Rewritten browser test explicitly selects the parent and leaf, verifies both ranges before and after each viewport transition, then continues the original debugger checks.
- No production HTML change in the retest kit. The 19 browser passes remain applicable. The revised mobile run is still pending; remaining mobile debugger assertions were not reached in the external run.
- Run only `tests/Run-Chromium-Mobile.cmd` from the extracted retest kit and return its report ZIP.

# RC100 validation

- 103/103 Node workflow invocations passed; [regression report](../../../tests/results/rc100-regression.txt). Additional fixture has two complete WriteRequests in one physical frame, two distinct items per request, two separate primitive arrays in the first request. The actual app controller tests physical, message and single-chunk PDU trees, exact/disjoint parent and child byte offsets, recursive copy and filtering with manual collapse/reopen.
- Full captured-frame filter tested with the file-backed bitmap evaluator, exact hex, shorthand hex, colon-hex regex, slice, UTF-8 and negative cases; existing payload text regex checked.
- Independent wire test: 21 synthetic fixtures, 431 frames, 2,715 wire checks, 13,661 full/truncated decodes. Python scripts compile.
- Actual Chromium/W2UI is not available in the local environment. Extended detail and raw-filter browser tests are part of the 20-test standard suite. RC99 mobile and RC100 browser results are pending; real-life capture and native reference validation remain open.

# RC99 validation
- External RC98 Windows Chromium retest: 8/9 passed, four setup steps passed, none skipped. [Sanitized report summary](../../../tests/results/rc99-external-summary.txt).
- All seven other RC96 failures and the new detail UI test confirmed with actual Chromium/W2UI. Remaining failure: Settings → Plugins content horizontal overflow on the narrow viewport. RC99 bounds intrinsic widths; exact offending control was not identified by the original assertion.
- 102/102 Node workflow invocations passed; [regression report](../../../tests/results/rc99-regression.txt). Python tests compile, standard list has 19 tests. The enhanced mobile browser test checks all three plugin subtabs and advanced options; actual RC99 browser run not performed locally (Chromium executable unavailable).
- tests/Run-Chromium-Mobile.cmd starts the focused repeat; tests/Run-Chromium-Tests.cmd runs all 19 on RC99. Real handset and independent real capture validation remain open.

# RC98 validation

- External RC96 Windows 11 / Python 3.13.5 / Playwright 1.57: 4/4 setup, 10/18 browser tests passed; eight failed.
- Three W2UI checks hit frozen-table/spacer selectors rather than actual data cells. Mobile and Lua Watch failed on Windows cp1252 decoding; JS tree expected a legacy group name and old expand event.
- Packed-metadata regression reproduces the RC97 failure (missing reconstructed expert metadata); the same real PCAP fixture passes under RC98 for IR, Wasmoon and JS. No real Chromium run is claimed for RC98.
- All 102 Node workflow invocations passed; [regression report](../../../tests/results/rc98-regression.txt). Python scripts compile, targeted list includes nine cases.
- RC96 actual W2UI 100k-packet filter Apply-to-grid-return: 26.4–35.4 ms; next foreground frame opportunity: 31.3–41.4 ms (six samples, not physical display latency). Synthetic 100k import app total: 427 ms (separate performance test).
- [Anonymized external report summary](../../../tests/results/rc98-external-summary.txt). Original logs contain personal local paths and are not distributed.

# RC97 validation
- 102/102 Node workflow invocations passed; [regression report](../../../tests/results/rc97-regression.txt).
- New deterministic OPC UA 1000-byte WriteRequest test validates exact spans, array grouping, recursive copy and regex; TRDP grouping verified.
- Actual W2UI/Chromium interaction test added to runner; not executed locally (Chromium unavailable). See CHROMIUM-TESTS-DE.md.
- Hex view remains windowed to 16 KiB; the full selected range is retained.

# RC96 validation
- All 101 Node workflow invocations passed; [regression report](../../../tests/results/rc96-regression.txt).
- Both native Lua 5.4 Python scripts passed after correcting stale shim extraction and Address assertion; [native report](../../../tests/results/rc96-native-lua.txt).
- Wasmoon activation gate fixed, real embedded runtime tested with browser-shaped Node adapter; plugin trust, live mutation and limits regression.
- Chromium startup failed locally; [browser launch log](../../../tests/results/rc96-browser.txt). Windows test runner and actual W2UI 100k-packet filter-interaction test included; actual browser/Windows execution remains pending.
- Runner checked for status, timeout and reports even if Chromium cannot start. See CHROMIUM-TESTS-DE.md for external acceptance instructions.

# RC95 validation
- All 100 Node workflow invocations passed on the final source; [regression log](../../../tests/results/rc95-regression.txt).
- Production numeric leaf path: exact bitmap and ordinary predicate equivalence, missing/null/NaN values, tail/chunk boundaries, canonical aliases, sparse exceptions, pair/transformed operands, plain-adapter fallback, warm cache and generation cancellation.
- Production interaction timing deterministic clock and callback tests: queue and grid return, double-frame opportunity, superseded and hidden samples.
- Seven alternating cold pairs per size (100k, 380k, 1M synthetic typed columns). Exact mask verified every run. See [raw benchmark log](../../../tests/results/rc95-filter-benchmark.txt) and PERFORMANCE.md. Not a real W2UI or capture-throughput benchmark.
- Static Pages review: 32 documentation pages, 912 local links, exact app/demo bytes and two graph exports validated; no deployment.
- Real browser unavailable locally; foreground paint, remote WS/WSS, sustained live CPU/heap/RSS and real-reference capture tests remain outstanding.

# RC94 validation
- All 99 Node workflow invocations passed, including independent wire validator and the OPC UA regression.
- Independent wire oracle: 20 bundled synthetic PCAP/PCAPNGs, 430 frames, 2,704 independent physical values plus exact byte spans (zero issues). Ten selected captures/185 frames produced 13,661 full and truncated packet decodes with no exceptions/out-of-frame detail spans. 92 impossible OPC UA header size cases rejected by both paths, seven minimum-size candidate types and incomplete/invalid flags tested.
- Comparison adapter validated separately using synthetic reference rows (decimal/hex normalization, field presence, duplicates, frame mismatch and repeated fields); these are NOT external tshark results.
- Real tshark absent locally; strict reference invocation returned exit 2 with unavailable status. Actual comparison and real browser acceptance remain open. No user/production capture was supplied.
- See REFERENCE-VALIDATION.md for supported scope, commands and field mapping. Existing regression results: ../../../tests/results/rc94-regression.txt.

# RC93 validation
- All 98 Node workflow invocations passed (../../../tests/results/rc93-regression.txt); includes previous UI test and new RC93 dialog/copy contract test. Final targeted checks after the narrow-window layout extension passed.
- Compared parsed HTML of six redesigned dialogs to RC92: all 124 existing ID/tag contracts preserved. New copy test proves the four bindings, selection-dependent guard and exact selected text, including stale/hidden and empty cases, through an adapter.
- Real W2UI test and screenshot candidates added for desktop/mobile analysis dialogs using synthetic S7 and industrial timing PCAPs; the script compiles but cannot run locally because Chromium has no executable (../../../tests/results/rc93-browser.txt).
- Decoder/filter/live paths remain unchanged. No external reference-PCAP/tshark comparison, real-browser layout or end-to-end performance claim.

# RC92 validation
- All 96 existing Node workflow invocations passed (../../../tests/results/rc92-regression.txt). New UI contract test passed (../../../tests/results/rc92-ui.txt), covering all 18 existing Analyze actions, four menu groups, semantic filter and separator controls, keyboard resizing/clamping and both W2UI resize calls through a small adapter.
- Extended real dependency mobile/desktop test includes Analyze group and menu placement, actual TCP Performance dialog activation and keyboard splitter behavior. Python compiles; not executed locally because Chromium binary is missing (../../../tests/results/rc92-browser.txt).
- No real browser layout, screenshot or accessibility conformance claim; actual W2UI visual acceptance remains the RC92 gate. No new measured performance claims.

# RC91 validation
- All 96 Node workflow invocations passed (../../../tests/results/rc91-regression.txt). No core behavior changes.
- Deterministic demo generation and both SVG exports plus metadata reproduced byte-identically; 440 packets / 9 endpoints / 11 directed links, 416 TRDP packets / 7 endpoints / 7 directed links.
- Python screenshot runner and documentation tools compile; static Pages build and local links, app/fixture bytes, graph image dimensions and metadata checked using tests/docs-rc91.py.
- Native topology exports are not full UI screenshots. Real Chromium and authentic W2UI screenshot generation and interaction checks remain pending; Chromium executable missing locally. Windows 7 compatibility, release license and real-grid performance gates remain open.

# RC90 validation
- All 96 Node workflow invocations passed (`../../../tests/results/rc90-regression.txt`). New `live-latency-rc90.mjs`: bounded receipt groups and 256-sample statistics; deterministic 100-ms timer plus simulated 8-ms physical processing, separate simulated 420-ms analysis, no timer starvation and final catch-up; exact matches/deltas for 50 candidates out of 9,050, grid row object reuse, sorting, full-analysis and unsupported-filter fallback, preserved edit draft.
- Final 500k raw transport/metadata stress passed: 49,352,930 source bytes; 62 bounded batches; exact SHA-256; not a decode/UI latency benchmark. The new browser smoke uses a real loopback WebSocket and W2UI test double; executable missing locally (`../../../tests/results/rc90-browser.txt`). Real W2UI paint, remote capture latency, live reference-hardware performance, and previous release gates remain open.

# RC89 validation
- All 95 Node workflow invocations passed (../../../tests/results/rc89-regression.txt); final stress test with 500,000 records passed (../../../tests/results/rc89-final-targeted.txt).
- Production raw receive buffer and File/Blob continuation: 49,352,930 bytes, 62 bounded append batches, maximum 8,192 records, unchanged SHA-256 across original and exported bytes; final duplicate receive arrays 524,288 bytes with 256 KiB test block configuration (not overall RAM). Multi-section mixed-endian PCAPNG, metadata suffix, stream message splitting, incomplete suffix and packet/byte limits. Additional malformed PCAPNG interface and cap-length validation, valid prefix retained.
- Real file reader stale-tail append race; production live scheduler adapter with simulated full-analysis cost, adaptive cooldown and final analysis-only pass, bounded drain, correct counts, no duplicate imports. Production addCaptures and actual fragmented IPv4 PCAP prove deferred fragment completion across appends.
- Browser smoke added to CI using real WebSocket, staged fragmented UDP and high-rate backlog; local Chromium cannot launch (exit 127; executable missing, ../../../tests/results/rc89-browser.txt). Real browser performance, memory RSS, full decoding throughput, multi-hour and TLS WebSocket tests remain open. No rolling eviction or truly incremental unified analysis.

# RC88 validation
- All 94 Node workflow invocations passed (../../../tests/results/rc88-regression.txt); final targeted test includes additional production Expert table-controller checks (../../../tests/results/rc88-final-targeted.txt).
- Actual media TCP and UDP and IPv4 fragment PCAP fixtures through the production indexUnified/extraDissection/controller; Compiled IR and JS for TCP/UDP/IP, embedded Wasmoon 1.16.0 Lua 5.4 actual WASM for TCP/IP. Two messages completing in one frame count separately; source frame IDs, exact selected tree, sibling-specific filter, completion frame projection, CSV, actual PCAPNG comment export, repeated index and disabled analysis clean-up tested.
- Event projection cap, retained per-message data, physical/manual annotation preservation, no probe publication, incomplete TCP requests, stale message selection protection, filter-preserving frame navigation through DOM adapter.
- Full browser CI smoke included. Local Chromium failed to start (exit 127; executable missing, ../../../tests/results/rc88-browser.txt). Real browser interaction and live capture performance remain unverified. Wasmoon custom UDP application fragmentation remains unsupported; no automatic comment API Lua-to-JS migration.

# RC87 validation
- All 93 Node workflow invocations passed (../../../tests/results/rc87-regression.txt). Final targeted test after adding actual media TCP PCAP reconstruction passed (../../../tests/results/rc87-final-targeted.txt).
- Actual Wasmoon 1.16.0 Lua 5.4 embedded WebAssembly, production async RPC route, IR differential prefixes, positive byte requests, one-more-segment, canonical dissect_tcp_pdus, repeated fields and exact spans, complete PDU boundaries/provenance, physical fragments suppressed and TCP gap behavior. Actual media-tcp.pcap passes through production native decoder, stream reconstruction and the async Wasmoon route; both byte-exact PDUs and frame IDs match golden fixture.
- Real W2UI browser smoke added to CI; local Chromium executable missing (exit 127, ../../../tests/results/rc87-browser.txt). Browser interaction and live capture performance remain unverified.
- Explicit limits: replayable dissectors only; no rollback of arbitrary Lua state, no FIN completion, no custom Wasmoon UDP fragmentation or complete Wireshark emulation.

# RC86 validation
- All 93 Node workflow invocations passed (../../../tests/results/rc86-regression.txt); final focused tests in ../../../tests/results/rc86-final-targeted.txt.
- Real Wasmoon 1.16.0 Lua 5.4 WASM, generic/optimized/native IR, real four-frame PCAP, exact byte ranges, typed ByteArray returns, endian prefix, stringz next offsets, parent TVB bounds, malformed and truncated OIDs, invalid hex, zero-length and large exact arcs, debugger and JS migration regression.
- Browser smoke added to CI; local Chromium process failed before launch with exit 127 (../../../tests/results/rc86-browser.txt). Full UI check remains open.
- OID MIB names, arbitrary precision arcs, range-less fields, further field kinds and full string/time encodings are unsupported. New APIs aren't automatically ported to JavaScript.

# RC85 validation
- All 92 Node workflow invocations passed; ../../../tests/results/rc85-regression.txt. Final focused results: ../../../tests/results/rc85-final-targeted.txt.
- Generic/optimized/native fixed layout Lua differential checks, actual Wasmoon/Lua 5.4 worker expert metadata, JS worker and direct callback, actual 10-frame PCAP through production Lua indexing, exact finding filters, CSV formula mitigation, stage/rejection/error guards and generated data removal.
- Browser smoke added to CI; local Chromium boot failed before application start (exit 127), ../../../tests/results/rc85-browser.txt. UI interaction not validated locally.
- Limit: only physical frames; JS opt-in, bounded generated events, built-in severity remains rule-specific.

# RC84 validation
- All 91 Node workflow invocations passed; ../../../tests/results/rc84-regression.txt. Final focused tests: ../../../tests/results/rc84-final-targeted.txt.
- Compiled IR, real Wasmoon/Lua 5.4 and JS callback tests: accepted and rejected packets, generated comments, expert warning, stage guard, independent manual annotation editing and removal. JS worker/ColumnStore and PCAPNG binary comment option tested.
- Browser UI remains unverified: Chromium executable absent; ../../../tests/results/rc84-browser.txt. Global Expert aggregation and reconstructed-message comments are not included.

# RC83 validation
- All 90 Node workflow invocations passed (../../../tests/results/rc83-regression.txt). Final focused tests include real two-frame PCAP, exact quoted filters and byte ranges, signed and unsigned wrapping, masks, powers, shifts/rotations, binary round-trips and Watch.
- Compiled IR and actual Wasmoon 1.16.0 WebAssembly/Lua 5.4 worker adapter each passed 290 deterministic arithmetic vectors covering signed/unsigned division, remainder and product, including min/max, division-by-zero and random values. Actual Wasmoon debug watch verified.
- Real W2UI browser smoke attempted but Chromium binary missing (exit 127 before application launch); ../../../tests/results/rc83-browser.txt. Browser smoke added to CI.
- Limits: typed wide fields serialized as decimal strings, no full typed numeric ranges or large enum mappings, no class-based JS migration; see LUA-API.md. Browser verification still pending.

# RC82 validation
- All 89 Node workflow invocations passed (../../../tests/results/rc82-regression.txt). Targeted Address tests run in optimized, generic and native-enabled IR, and real Wasmoon/Lua 5.4 WebAssembly in a Node worker adapter. Matching values, comparator/normalization, malformed literal and missing metadata handling, selected FieldInfo and pinfo address context, Watch and byte ranges verified. Final targeted results: ../../../tests/results/rc82-final-targeted.txt.
- Real two-frame PCAP fixture (valid and truncated) decoded through the native packet decoder and IR with native FieldInfo and Ethernet metadata. Filter tested. PacketExplorer-specific fragment callback string metadata regression checked.
- Full W2UI Chromium test attempted; missing Chromium binary (exit 127 before application launch), ../../../tests/results/rc82-browser.txt. Browser smoke added to CI.
- Limits: literal addresses only, no DNS/other families/actual Wireshark userdata, no Address class JS conversion; standard Lua address values now typed, use tostring for old string use. See LUA-API.md.

# RC81 validation
- All 88 Node workflow invocations passed (../../../tests/results/rc81-regression.txt). Final targeted test includes the real PCAP fixture and exact quoted equality/inequality at one-nanosecond separation.
- Actual Wasmoon 1.16.0 WebAssembly/Lua 5.4 in a Node worker adapter and Compiled IR produce matching epoch and negative 1ns delta, correct explicit and implicit endian byte ranges, generated item and invalid nanosecond rejection. Both debug Watches show the exact NSTime value. See ../../../tests/results/rc81-final-targeted.txt.
- Real W2UI browser smoke attempted but Chromium executable unavailable (exit 127 before launch); ../../../tests/results/rc81-browser.txt. Browser smoke included in GitHub CI.
- Limits: time values represented as decimal strings; dates, numeric/range filter semantics, other encodings, capture timestamp precision and Lua-to-JS migration not implemented. See LUA-API.md and RELEASE-AUDIT.md.

# RC80 validation
- All 87 Node workflow invocations passed; ../../../tests/results/rc80-regression.txt. Final targeted tests repeated after final documentation and module-role check (../../../tests/results/rc80-final-targeted.txt).
- Actual Wasmoon 1.16.0 WebAssembly/Lua 5.4 runtime in browser-shaped Node worker adapter decoded the same ten-frame telemetry PCAP via nested modules, including repeated require identity and unused module, nil/false export, missing, duplicate, reserved, cyclic and late-loading cases. Real debug hook reached nested imported filenames and caller stack. Compiled IR example, role detection and project manifest/diagnostics controller regressions passed.
- Real W2UI browser test (tests/wasmoon-modules-rc80-browser.py) attempted; Chromium executable missing before app launch (exit 127), ../../../tests/results/rc80-browser.txt. CI added for full browser test.
- Remaining limitations: Wasmoon first-time module initialization limited to activation, aggregate packet/route counters, trusted-only runtime, no native TCP reassembly, previous protocol/browser/packaging/license gates in RELEASE-AUDIT.md.

# RC79 — validation
- All 86 Node workflow invocations passed (../../../tests/results/rc79-regression.txt). Final targeted RC79 tests repeated after adding production indexer test and Help (../../../tests/results/rc79-final-targeted.txt).
- Real embedded Wasmoon 1.16.0 Wasm ran native Field.new and FieldInfo, repeated/missing values, packet context isolation, IPv6/CHAR, GUID and framenum on Node browser-shaped worker adapter. Actual IR/compiler/migration/debugger and native decoded telemetry PCAP indexer also exercised.
- New real W2UI browser smoke attempted; Chromium executable missing (exit 127 before application launch). Log ../../../tests/results/rc79-browser.txt. No actual browser validation or exhaustive Wireshark conformance claimed.
- Scope and remaining limitations: LUA-API.md and RELEASE-AUDIT.md RC79 addendum.

# RC78 — validation
- 85 Node workflow commands passed, including actual Wasmoon runtime and RC78 folder/stream/reference controller regression. Log: ../../../tests/results/rc78-regression.txt.
- Real W2UI test extended for stream filter/export, reference draft and folder picker. Attempt blocked before page launch: /usr/lib/chromium/chromium is missing (exit 127). Log: ../../../tests/results/rc78-browser.txt. No actual browser/UI success claimed.
- Protocol and Lua parity findings are documented in RELEASE-AUDIT.md. They do not establish exhaustive conformance.

## RC77 — Live filter editing
- Production filter controller regression tests repeated refreshes with valid/unapplied or invalid/incomplete draft, unchanged caret, committed view, queued Apply/Enter/Reset snapshot, invalid explicit submission and background fallback. Existing tests unchanged; all 84 configured Node commands passed (../../../tests/results/rc77-regression.txt). Executable inline scripts parsed.
- Actual staged WebSocket capture browser test with W2UI adapter configured in CI; local Chromium executable missing (../../../tests/results/rc77-browser.txt). Real browser focus and remote SSH example were not exercised locally.

## RC76 — OPC UA password visibility and detail layer settings
- Production application pipeline with synthetic PCAP tests complete single-chunk and multi-chunk ActivateSessionRequest, encrypted-token labeling, default hidden/opt-in disclosure, no password in index/decoded metadata, exact byte range and original frame mapping, unknown-policy candidate, invalid UTF-8/all truncated prefixes.
- Settings migration/defaults, validation, stable layer ordering and reference metadata hiding tested. All 83 configured Node regression commands passed (../../../tests/results/rc76-regression.txt). All executable inline scripts parsed. Chromium UI interaction test configured in CI; local Chromium executable missing (../../../tests/results/rc76-browser.txt). Real browser/W2UI and user capture not checked.

## RC75 — Dialog usability and TCP Performance
- 37 static dialogs inspected for headings and actions; shared control CSS and title naming, generic analysis grid host-resize lifecycle. The two dynamically created named dialogs use existing window controls; unnamed transient editors receive shared native dialog CSS.
- TCP production controller test verifies search, scope, retransmission/window/partial-capture filters, selected stream and zoom preservation, no-results actions and directional statistics from synthetic measurements.
- All 82 configured Node regression commands exited successfully (../../../tests/results/rc75-regression.txt); executable inline scripts parsed. Browser fixture test configured in CI (desktop/mobile layout, TCP filtering, chart and frame navigation). Local Chromium binary missing: actual browser and W2UI visual check not performed (../../../tests/results/rc75-browser.txt).
- No real-life user capture benchmark; TCP sequence/ACK/window measurement algorithms unchanged.

## RC74 — Columns usability
- Production column editor controller tested using minimal DOM/W2UI adapters: search, group selection, indexed/registered/saved fields, 200-result paging bound, no-result state, add/edit/title/width validation, exact preview value, drag/reorder/width and remove, final settings validation (tests/columns-rc74.mjs).
- Browser click/save/cancel test configured (tests/columns-rc74-browser.py), but local Chromium executable missing before interaction (../../../tests/results/rc74-browser.txt). Actual W2UI/browser layout remains unverified.
- All 81 configured Node regression commands completed with exit status zero; all executable inline scripts parsed. See ../../../tests/results/rc74-regression.txt.

## RC73 — Protocol field byte ranges and legacy Lua bytes
- All 80 configured Node regression commands completed with exit status zero (../../../tests/results/rc73-regression.txt); final targeted and syntax checks.
- Exact UA service field spans across Read/Write, arrays, nested ExtensionObjects, explicit StatusCodes, truncation and unique whole-frame mapping. Actual app message controller checked with synthetic capture and grid/DOM adapters.
- TRDP PD fixture verifies original dataset raw/scaled/array ranges and truncated dataset rejection; reconstructed detail controller on the same captured UDP bytes, MD header and Modbus PDU offsets.
- Lua test plugin runs in IR and converted JavaScript, and real Wasmoon 1.16.0 worker adapter; exact lowercase hex and byte ranges (../../../tests/results/rc73-wasmoon.txt).
- Chromium click/highlight test configured, but local Chromium executable missing before interaction (../../../tests/results/rc73-browser.txt). Real browser and user's capture/plugin remain untested.

## RC72 — Frame navigation and midstream OPC UA
- All 78 configured Node regression commands completed with exit status zero; all executable inline scripts parsed. See ../../../tests/results/rc72-regression.txt.
- Production navigation/controller tests cover existing sorted/paged view, excluded target, return, no filter mutation and nanosecond reference precision.
- Synthetic four-frame capture (no SYN/OPN, invalid prefix, split header, reverse response and 23-byte TCP gap) verifies three chunks and service rows, exact frame IDs and binary reread, service value 42.5 and no automatic transactions for unverified candidates.
- Negative cases cover known secured policy, incomplete chunk, random bytes and trailing service bytes.
- Chromium/W2UI-adapter test configured; local Chromium executable missing before any interaction (../../../tests/results/rc72-browser.txt). No real user capture or real browser/W2UI validation claimed.

## RC71 — Multi-engine debugger
- All 75 configured Node regression commands completed with exit status zero (../../../tests/results/rc71-regression.txt); final targeted tests and executable inline scripts checked.
- Actual Wasmoon 1.16.0: source lines, native debug.sethook, locals/upvalues, call stack, capture-backed memory, exact decode result, bounded trace preserving result, and production isolated replay controller under browser-shaped worker adapter (../../../tests/results/rc71-wasmoon-debug.txt).
- JS logging threshold, search, guard, old psPrint, disabled worker eligibility retained; exact JS checkpoint line/variables, stack, payload memory, field parity and 1024 point bound (../../../tests/results/rc71-js-debug.txt).
- Existing IR debugger modal/watch/stack/breakpoint and memory tests passed; Chromium/W2UI integration script configured, local Chromium executable unavailable (../../../tests/results/rc71-browser.txt).
- No arbitrary JS auto-instrumentation/VM suspension or state-history replay claimed.

## RC70 — Real WebAssembly Lua
- All 74 configured Node regression commands completed with exit status zero (../../../tests/results/rc70-regression.txt); all executable inline scripts parse.
- Actual upstream Wasmoon JS/WASM (not a Lua mock) in a browser-shaped Node VM/worker adapter: exact asset SHA-256, native WASM validation, Lua 5.4 bit operation, UDP route/fields, byte ranges, unmatched port, JS-load failure, retry and cleanup. Real telemetry PCAP: 10 frames, sequences 100–106 and 108–109, value 10 and expected short-frame diagnostic.
- Actual dropdown/reload controller with DOM adapter: no installed plugins, activation gating, failed runtime stops legacy runtime and displays diagnostic, explicit IR return; separate final test log (../../../tests/results/rc70-wasmoon-real.txt).
- Chromium UI integration test configured with W2UI adapter and external network blocked; local Chromium executable missing (../../../tests/results/rc70-wasmoon-browser.txt). Installation attempt also blocked. Real browser and W2UI behavior not claimed.

## RC69 — Industrial timing
- All 73 configured Node regression commands completed with exit status zero (../../../tests/results/rc69-regression.txt). Inline scripts and module syntax checked.
- Synthetic 24-frame nanosecond capture: TRDP modular wrap, sequence gap and late recovery, original timestamp regression, PROFINET modular tick wrap and distinct VLANs, distinct EtherCAT datagram patterns and different WKC values. Exact timestamp precision, XML/default/manual reference, statistics, histogram, indexed fields, caps and cancellation passed.
- Actual Timing application controller with Node DOM and grid adapters: scan/commit, filters, stream/sample grids, histogram bin selection, packet navigation, CSV, capture reindex invalidation.
- Isolated Node timing benchmark: 380,000 synthetic predecoded observations in one stream, 818.84 ms, heap delta 196.93 MiB before GC and 92.91 MiB after GC. Excludes real PCAP import, browser, grid and timing column commit (../../../tests/results/rc69-timing-benchmark.json).
- Browser test configured; local Chromium executable missing before any interaction (../../../tests/results/rc69-browser.txt). Real browser/W2UI and industrial wire capture comparison remain open.

## RC68 — QUIC v1 and HTTP/3
- All 71 configured Node regression commands completed with exit status zero (../../../tests/results/rc68-regression.txt). All inline scripts and module pass syntax checks.
- RFC 9001 Appendix A.1 initial key, IV and header protection vectors plus A.3 complete server Initial protected packet and expected ACK/CRYPTO plaintext passed. Independent Node AES-256-GCM short packet and Python cryptography AES-128-GCM synthetic QUIC v1 packet producer with independent AES-ECB header protection passed.
- 10-frame synthetic fixture includes split CRYPTO, coalesced Initial/Handshake, interleaved/out-of-order streams, SETTINGS, QPACK static/literal/Huffman, dynamic-reference diagnostic, FIN-complete bodies, corrupted packet and wrong-key rejection. Handshake messages and secrets are synthetic, not an actual endpoint TLS transcript.
- Actual indexUnified/indexTransactions/selection functions under Node with grid and DOM adapters verify two HTTP/3 matched transactions, three reconstructed bodies, independent stream filters, compressed QPACK byte highlight and key clearing (public Initial remains). Bulk decode parity, packet-number rollover, overlap/gap and 2,000 malformed inputs passed.
- New Chromium test configured; local executable missing before any interaction (../../../tests/results/rc68-browser.txt). Real browser/W2UI, real QUIC endpoint corpus, QUIC v2, migration, key updates, dynamic QPACK and large-QUIC performance are not verified.

## RC67 — PROFINET RT/DCP and EtherCAT
- All 69 configured Node commands exited successfully (../../../tests/results/rc67-regression.txt). Core and module script syntax checked.
- Synthetic 20-frame fixture includes RT class 1/2 cycles (including rollover, invalid data and VLAN), Alarm ID, DCP Identify/Get/Set/Hello, indexed device properties and response error, EtherCAT multi-datagram frames, position/logical/register addressing, WKC 0/1/3, padding, unsupported type, bad chaining, malformed DCP padding and real snaplen truncation.
- Exact byte offsets, indexed/canonical display filters, column-batch parity, all truncation prefixes and 3,000 deterministic malformed inputs passed. Industrial overview text, protocol hierarchy and Expert Overview filters tested against actual functions.
- Browser smoke test is configured; local Chromium executable missing before page interaction (../../../tests/results/rc67-browser.txt). No new real W2UI, hardware, tshark comparison or industrial throughput claim.

## RC66 — Native HTTP/2 and HPACK
- All 68 configured Node regression commands completed with exit status zero (../../../tests/results/rc66-regression.txt). All inline scripts and the ES module pass syntax checks.
- Independent libnghttp2 fixture header blocks and RFC 7541 Huffman example, dynamic-table and malformed HPACK tests, multiplexed frames, CONTINUATION, padded DATA, trailers, body reconstruction, intermediate responses and 2,000 malformed inputs passed.
- The 108-frame fixture uses independent locally generated HPACK blocks and Python ssl/OpenSSL TLS 1.3 ALPN h2. Both cleartext and encrypted TCP sessions are segmented, with parallel streams and distinct bodies. Actual application index and transaction functions under Node with grid and DOM adapters verify four matched transactions, exact compressed GET header representation (0x82), stream-specific filters, body bytes and removal of TLS-derived HTTP/2 rows when keys are cleared.
- New Chromium integration test with a W2UI test double is configured; local launch fails before page interaction because /usr/lib/chromium/chromium is unavailable (../../../tests/results/rc66-browser.txt). Real browser/W2UI verification and an independent external capture corpus remain open.
- No complete HTTP/2 conformance, HTTP/1 Upgrade, HTTP/3, QUIC or gRPC coverage is claimed.

## RC65 — TLS metadata, session analysis and authenticated decryption
- All 66 configured Node commands completed with exit status zero (../../../tests/results/rc65-regression.txt). Core, inline scripts and module pass syntax checks.
- Fixture generated using Python ssl/OpenSSL MemoryBIO, without external network or real user secrets: actual TLS 1.2 and TLS 1.3 sessions, split TCP record headers, certificates with two DNS SANs, ALPN, bidirectional application data, TLS 1.3 authenticated close_notify. The supplied test key log contains only five fixture secrets.
- Both actual fixture sessions negotiated AES-256-GCM. The independent AES-128 Node crypto record producer exercises TLS 1.2/1.3 key derivation, epoch/counter handling, authentication and payload recovery. Wrong key and corrupt-record rejection, 2,000 deterministic mutated handshake inputs, truncation prefixes, bulk/individual column parity and canonical filters passed.
- Real application indexUnified/indexTransactions/selection functions tested under Node with grid and DOM adapters. Exact SNI hex range, two Hello transactions, authenticated Finished directions, certificate fields, selected ALPN, plaintext message rows, and removal on clearing keys passed.
- New TLS browser test is configured. Local Chromium launch failed before page interaction because /usr/lib/chromium/chromium is missing (../../../tests/results/rc65-browser.txt). No new real W2UI/browser-client verification is claimed. No certificate trust validation, TLS CBC/CCM/ChaCha20, renegotiation, TLS 1.3 0-RTT/HRR/KeyUpdate, QUIC or HTTP/2 decoding.
- No secrets from real users or external traffic used; the example TLS secrets are intentionally included solely to reproduce the local test.
 
## RC64 — Classic S7comm
- All 63 configured Node commands completed with exit status zero (../../../tests/results/rc64-regression.txt). Core and module JavaScript syntax checked.
- Synthetic 16-frame capture covers COTP connect/confirm, negotiated S7 setup, three TCP segments for one request, two PDUs in one segment, COTP-fragmented response, header error, timeout and orphan. Tests validate structured fields, multi-item aliases, exact field ranges, reassembly boundaries, Decode As/Data override, column parity and every captured truncation prefix. An additional 2,000 deterministic mutated S7/TPKT inputs did not throw.
- Actual indexUnified/indexTransactions/selection functions tested under Node with grid and DOM adapters: virtual row, reconstructed bytes, byte highlight offset 18 length 2, canonical display filter, request/response links, latency and S7 result classification (../../../tests/results/rc64-app.txt).
- New Playwright test (tests/s7-browser.py) is configured but local Chromium launch failed before page interaction because /usr/lib/chromium/chromium is missing (../../../tests/results/rc64-browser.txt). No new real W2UI, real PLC or tshark comparison claim. RC63 browser evidence remains applicable only to RC63.

## RC63 — Dialogs and touch navigation

- Chromium 131, Playwright mobile emulation, real w2ui 2.0.0 CSS and JS provided locally. The mobile test checked 35 dialog shells for horizontal overflow and control bounds at 320×640, 360×740 and 740×360. It exercised Plugins, Columns, Named Filters, Virtual Fields, Performance & Storage and Help. A shell check does not exercise every feature in each dialog.
- The touch scenario uploads the existing Lua debugger module and entry, enables them, imports debug.pcap, selects a packet and filters for dbgproto.value. The selected bytes at offsets 28 and 29 survive the switch from portrait to landscape, desktop and back. The test steps through the Lua helper, selects its caller, watches buf, checks the highlight and filter across rotation and operates maximize and restore.
- Desktop Chromium also passed the real w2ui grid, Settings, resizing, stack, sorting, filtering, text selection and memory checks. Browser output is in ../../../tests/results/rc63-browser.txt. No physical phone, native mobile keyboard or other browser engines were tested.
- Node regression log is in ../../../tests/results/rc63-regression.txt.

## RC62 — PacketExplorer UI and debugger

- All 61 Node commands from the smoke test workflow passed, including named and recursive Lua frames, caller variables and memory, the three message-row modes, conversion, and the settings validator. See ../../../tests/results/rc62-regression.txt.
- Chromium 131 with actual w2ui 2.0.0 JS and CSS routed from local copies passed tests/lua-watch-browser.py. The test imports and enables a helper module and a dissector, opens a PCAP and checks frame navigation, filtering, sorting, memory selection, text selection by mouse, dialog geometry, grid reflow and all Settings categories. The new name appears in the header and title.
- The separate IP-reassembly browser test with the grid adapter passed for Lua and JS. It expands the decode result before inspecting its contents. See ../../../tests/results/rc62-browser.txt.
- Dialog interaction tests focus on Settings and Lua Debugger. Other dialogs, native mobile touch and non-Chromium browsers have not been comprehensively tested.

## RC61 — Lua debugger Memory Watch

- All 60 configured Node test commands completed without failure (../../../tests/results/rc61-regression.txt). Targeted tests are in ../../../tests/results/rc61-targeted.txt. The HTML scripts and module passed Node syntax checks.
- The memory watch tests exercise the actual 1,301-byte UDP fixture, exact payload with nonzero backing offset, 512-byte paged hex/ASCII, cross-page highlight, bounds, immutable snapshot copy, independently allocated ByteArray and aliases, lexical shadowing, loop stepping and auxiliary snapshot limits. They also verify full IP-reassembled datagram bytes and all four UDP/TCP MEDIA message buffers. Normal decoding and tree results remain unchanged.
- Actual UI controller functions are tested with DOM adapters, including page and offset jumps, byte selection, variable selection, stepping back, out-of-scope watches, auxiliary buffers and close. The browser test is extended for actual Memory Watch interactions in CI. Local Chromium launch failed before page interaction because the executable was missing (../../../tests/results/rc61-browser.txt); real-browser rendering is unverified.
- Memory Watch is read-only and uses payload-relative offsets. It supports the existing Compiled IR debugger, with the original trace limits. Auxiliary buffer snapshots are bounded to 2 MiB / 1,024 backing arrays; the complete input TVB is navigable.

## RC60 — Settings validator / Lua protocol marker regression

- Reproduced the exact RC59 error `Invalid Lua field: cTelemetry` by compiling the shipped Chunked Telemetry Lua source with case-preserving mixed-case names and validating its generated catalog.
- All 59 configured Node test commands completed without failure (../../../tests/results/rc60-regression.txt). Targeted configuration and RC58 protocol-field/row tests are in ../../../tests/results/rc60-targeted.txt. The HTML script blocks and module passed Node syntax checks.
- tests/protocol-catalog-rc60.mjs exercises actual compiled plugin activation, actual Settings save/export/import handlers with UI adapters (including a draft opened before plugin activation), startup configuration load, workspace validation and both lowercase/mixed-case Proto names, real Chunked Telemetry PDU values, named filters, columns, colors, and tree-only accepted/rejected protocol markers. Ordinary namespaced fields, legacy-compatible catalog markers, JS/Designer and native TRDP compatibility remain valid; arbitrary/reserved bare field entries are rejected.
- The browser integration tests now distinguish 17 actual Chunked Telemetry fields from the extra protocol marker and exercise the real Settings export/save after activation. Local Chromium launch still fails before any page interaction because the executable is missing (../../../tests/results/rc60-browser.txt); no real-browser execution is claimed. Already overwritten settings cannot be restored by this fix.

## RC59 — Source-level Lua trace debugger

- All 58 configured Node test commands completed without failure (../../../tests/results/rc59-regression.txt). Targeted debugger, RC58 plugin tabs and RC57 print regression checks were also rerun (../../../tests/results/rc59-targeted.txt). The full HTML module and inline scripts passed Node syntax checks.
- Debugger tests compare exact decoded values and TreeItem output with the original active IR engine, including the three-frame debugger example, out-of-order fragmented IP/UDP example and all four complete UDP/TCP MEDIA payloads. Scope and original-name checks include local shadowing vs outer bindings, module/helper source and call depth, Tvb offsets with nonzero backing-buffer offsets, loop iteration, table previews, zero/false/nil, return-0 rejection, error line and bounded trace. The native telemetry example also matches. Normal indexing keeps the uninstrumented compiler and native plans.
- The actual dialog controller is exercised with DOM adapters: open, variable rendering, selected packet/datagram/message stage, source-line breakpoints, Continue, Step into/over/out/back, restart, clear, close, unsupported engine and end of trace. The IP-reassembled UDP browser test includes actual modal and breakpoint interactions in CI. A local Chromium launch failed before page interaction because the Chromium binary is missing (../../../tests/results/rc59-browser.txt); real-browser rendering is unverified.
- RC59 is a recorded selected-payload statement trace, not a live suspended VM. Trace is limited to 1,024 statement points and 48 variables per point; no legacy Wasmoon, converted JS source mapping, framing-probe debugging or variable editing is claimed.

## RC58 — IP-fragmented UDP application rows, protocol filters and plugin tabs

- All 57 configured Node test commands completed without failure (../../../tests/results/rc58-regression.txt). Targeted checks are recorded in ../../../tests/results/rc58-targeted.txt. The new file-backed test exercises eight real raw-IPv4 frames, out-of-order IP reassembly, native JavaScript, compiled Lua and the exact generated JavaScript. It verifies the virtual application row after the completion frame, UDP payload length and bytes, nested fields with no flat duplicate, a four-byte highlighted field (11 22 33 44) crossing the input fragment boundary, and physical-frame offsets for ordinary UDP. Also tested: selected byte ranges beyond the initial hex window, canonical and stage-qualified filter names, protocol-only matches, rejected/incomplete messages, autocomplete, named filters, columns, sibling isolation and reindex.
- Plugin settings test checks the three panels, unique control IDs, expected placement, keyboard navigation, scroll reset, diagnostics state and default tab. Native Lua 5.4 with the exact embedded compatibility shim verifies accepted/rejected protocol presence, nested trees, source offsets through sub-Tvb, generated/hidden fields and detail-only callbacks. This is not a full native Wireshark or Wasmoon WebAssembly test.
- The application tests exercise actual record, column and selected-detail functions with DOM/grid stubs. A new browser integration test for IP-fragmented UDP is configured in CI; the local Chromium executable is unavailable, so real-browser/W2UI rendering has not been verified. The user's own capture and Lua source were not available. No breakpoint/step debugger is implemented in this release.

## RC57 — Dissector print debugging

- All 55 configured Node test commands returned exit status zero (../../../tests/results/rc57-regression.txt). Targeted print test also verifies exact generated Lua/JS output and indexed/detail parity over the four-frame UDP PCAP, a short payload rejected after logging, empty/boolean/nil/multi-argument print, formatting/initialization/helper calls, disable/clear, bounded retention, native TCP prefix probe byte requests, worker eligibility and a fake Wasmoon worker bridge. Actual diagnostics handlers were exercised using DOM stubs (../../../tests/results/rc57-example-parity.txt).
- Exact embedded Wasmoon compatibility shim was exercised with native Lua 5.4 and injected Lua stand-ins for the host print hooks (../../../tests/results/rc57-native-lua.txt); initialization, frame/length, early return, format, nil/boolean and disabled state match. Not a complete Wasmoon WebAssembly or Wireshark runtime test.
- All HTML script blocks syntax-checked with Node. Full real browser UI / Wasmoon WASM execution remains unverified because local Chromium is not available.

## RC56 — ByteArray hex and Proto metadata

- 54 configured Node regression commands returned exit status zero (../../../tests/results/rc56-regression.txt).
- tests/lua-port-rc56.mjs: 1,080 differential payload/detail comparisons (15 cases x 72), exact example regeneration, nine decoded fields, protocol column, invalid bounds/oversize hex and read-only metadata diagnostics. Includes zero bytes, nonzero backing-buffer offsets, literal percent and alphabetic separators, lowercase/default uppercase, alias spelling, local ByteArray values, true Lua truth semantics and static field-prefix construction.
- Example capture has four Ethernet/IPv4/UDP frames; three decoded messages and one deliberately short rejected payload. The packet decoder, compiled Lua and generated JavaScript agree on values and details (../../../tests/results/rc56-example-parity.txt).
- Native Lua 5.4 with the exact embedded compatibility shim agrees on hex results and metadata, raw reads, native/alias names, bounds and read-only name (../../../tests/results/rc56-native-lua.txt). Not a direct Wireshark/tshark execution. Local Chromium remains unavailable; no browser test claimed.
- Full original user dissector not available. The given expressions were reproduced independently.

## RC55 — Readable loop generation

- All 53 configured Node test commands ran to completion with no logged failure (../../../tests/results/rc55-regression.txt). This includes existing native TCP desegment, UDP fragmentation, reassembled-message detail fields, TCP/UDP media dissectors and RC54 lexical/return regressions.
- 1,872 new deterministic Lua/JS comparisons over 13 cases and 144 combinations per case: screenshot loop, packet lengths, exact field/detail values, stable and mutated loop bounds, helper mutation, descending/non-unit steps, separated and nested scopes, reserved generated names and operator precedence. An additional test loads all seven frames of the supplied UDP PCAP through the packet decoder and tests equality with the original Lua and exact checked-in generated JS (../../../tests/results/rc55-example-parity.txt).
- Lua 5.4 with the PacketExplorer compatibility shim verified 36 additional screenshot-loop payloads (../../../tests/results/rc55-native-lua.txt). Not a native Wireshark/tshark execution.
- Full browser UI execution remains unverified: the local Chromium executable is unavailable. The screenshot was reconstructed as a complete minimal dissector, not the user's full Lua file.

## RC54 — Lexical binding and classic TCP migration

- 896 deterministic Lua/JS comparisons in tests/lua-port-rc54.mjs (16 fixture bodies × 56 combinations: capture length, nonzero backing-storage offset, packet values and detail enabled/disabled); includes callable TVB/range aliases, nested and explicit same-name declarations, reserved JS identifiers, mutable decoder/helper formal parameters, exact field/range and tree parity, chained TreeItem methods, static and packet-local closure capture, classic numeric and zero returns, independent errors and dependency diagnostics.
- The separate classic-scope PCAP contains six frames; exactly two rejected payloads and one accepted payload. Source Lua (Compiled IR) and the freshly emitted, byte-identical JS return expected values 0xa511, 34, 51, 7 and 99; payload-relative byte spans stay correct. The native Lua 5.4 library executes the same fixture with the PacketExplorer compatibility layer and independently verifies its expected fields and early zero-return rejection (tests/lua-shim.py). This is not a full native Wireshark/tshark execution.
- Full 52 Node-command regression (see ../../../tests/results/rc54-regression.txt); RC52 native desegment tests include 288 prefix/request/root comparisons, 1188 dynamic framing comparisons, 44 fragment descriptors, 42 full field/tree/rejection comparisons. RC53 message-row tests for Lua/JS/converted still use both binary PCAPs, four reconstructed messages, actual app selection/detail/hex functions and simulated error fallback.
- Syntax checked with Node. The browser conversion gate was extended to import/convert/download/reimport the classic-scope Lua example and load its PCAP. Local Chromium launch still fails before any browser interaction (missing executable, ../../../tests/results/rc54-browser.txt), so full UI/W2UI execution is not claimed. The user's original Lua file was not provided; the reported patterns were reproduced with independent sources.

## RC53 — Message-row selection and Protocol Fields

- Full regression: all 51 Node commands in `.github/workflows/test.yml` passed (see `../../../tests/results/rc53-regression.txt`). Module syntax checked with `node --check`. The expanded file-backed message-row tests were then rerun for JS, Lua and freshly converted Lua.
- `tests/message-rows.mjs`: two actual example PCAP captures (19 physical frames, 4 distinct message rows), namespaced records, W2UI-shaped click events, actual `renderDetails`/ `setDetailGroups` and `showHex` application functions with stub grid/DOM adapters. Verify visible-record group names, BMP/SND subtrees, every message's own width and exact byte offset/length (26, 4), byte-for-byte hex, filter reset, immediate indexed values, simulated read and detail-decoder failures, rapid async reselection, no repeated native framing probe, toggling, sibling filter and reindex. The test does not claim to execute real W2UI.
- `tests/message-rows-browser.py` now clicks actual rendered rows and inspects Protocol Fields DOM, field filtering, byte marking, exact hex and exported bytes; supports both DOM-rendering mock and actual W2UI (`--real` / offline HTML). Release-integration CI includes real W2UI Lua and converted examples on Chromium, Chrome and Edge.
- Local real-browser attempt blocked before launch (`/usr/lib/chromium/chromium` missing, see `../../../tests/results/rc53-browser.txt`). The cloud browser declined file URLs. Thus a real-browser visual reproduction of the user's RC52 issue and end-to-end W2UI validation of RC53 remain unverified. The application-level empty-panel failure path was identified and tested with injected failures; a separate W2UI event issue was not proven.

## RC52 — Migration and native Wireshark-style TCP desegment

- All 51 Node scripts in .github/workflows/test.yml passed in the full RC52 regression (../../../tests/results/rc52-regression.txt). After the final mixed-framing/legacy-engine guard change, the targeted IR, native desegment, conversion and both converted/Lua message-row tests were rerun successfully. The module syntax was checked with Node.
- The original RC51 media Lua sources reproduce 8 unresolved issues each in RC51. RC52 generates zero unresolved issues for the original UDP and custom-framing TCP sources and for the adapted native-style TCP source. Shipped JS is byte-for-byte actual converter output. The original TCP source is retained under variants/.
- tests/lua-port-rc52.mjs: 1,188 exact framing-return comparisons, 44 fragment descriptors, 42 full field/tree/rejection comparisons (including nonzero DataView offsets, renamed parameters, malformed inputs and early returns). Numeric modulo, math.min/max, generic helper-loop returns, and unsupported registrations are covered.
- tests/native-desegment.mjs: 288 prefix/request/root comparisons for native media Lua and its generated JS, full field/detail parity, exact additional-byte requests, nonzero offsets, one-more-segment return, several messages in one TCP segment, incomplete tail, gap and unsupported FIN diagnostics. The original media capture produces exactly two separate completed TCP message rows, even though its completion segment contains both.
- tests/message-rows.mjs runs actual original binary PCAPs with Lua, shipped JS and code converted during the test: 19 physical frames and 4 virtual MEDIA rows in each run, exact reconstructed bytes and per-message fields/trees, sibling filtering and repeatable reindex. Node stubs exercise application record/column/detail functions, not rendered W2UI DOM.
- Added browser CI mode to import both Lua entries, use the actual Convert to JS dialog, verify exact generated text, download and import the results, activate only JS and open both captures. Local Playwright could not launch Chromium (missing /usr/lib/chromium/chromium); see ../../../tests/results/rc52-browser.txt. Actual Wireshark/tshark is also not installed. No claim of full Wireshark interoperability or browser rendering verification. No FIN-based request execution or generic UDP desegmentation is claimed.

## RC51 — Virtual message rows and Lua dynamic framing

- All 48 Node regression scripts listed in .github/workflows/test.yml passed (including the two new message-row runs). See ../../../tests/results/rc51-regression.txt. The complete HTML module also passed `node --check`.
- Both new tests use actual captured Ethernet/IPv4 bytes, the actual JS or Lua IR plugin engines, the real column store and `indexJs` / `indexUnified`, plus the main grid's actual record/column rendering and selected-message detail functions with UI stubs. Each run verifies 19 original rows + four separate completed MEDIA rows, disjoint IDs, completion-frame placement, distinct 140/148-byte lengths, individual protocol/info, chunk hierarchy, message hex, source frame links, suppression of aggregate frame detail fields, toggle-off, a sibling-specific filter, incomplete/conflicting UDP handling and repeatable reindexing. Both framing callbacks request precisely [3,8], [40,78], [148,148] (available, requested).
- Added Playwright integration scripts (both JS and Lua modes), but a real browser run was **not possible here**: the available Chromium launcher points to a missing executable (/usr/lib/chromium/chromium), before any page was opened. See ../../../tests/results/rc51-browser.txt. The Node tests exercise actual record/column/detail functions with stubs, not W2UI DOM rendering; visual/browser interaction remains to be verified.
- Dynamic Lua framing/fragment callbacks are manually mirrored by the JS examples; their automatic Lua-to-JS migration and legacy Wasmoon execution are not claimed. No new incremental UDP live cache or message-level export of physical PCAP records.

## RC50 validation

- All 46 Node regression commands in the CI workflow passed. The new `tests/media-reassembly.mjs` loads actual Ethernet PCAPs, calls the original PacketExplorer packet decoder, column store, indexJs and indexUnified code (unrelated analyses and background-worker scheduling stubbed), verifies four complete messages, byte-exact unifiedBinary exports, actual display-filter compiler results, reconstructed detail trees, source and completion frames, loss/conflict/duplicate handling and repeat indexing.
- UDP requested-length trace: [3,8], [40,78], [148,148]; verified invalid header, extra trailing data and size cap. TCP two PDUs complete in one segment and an exact retransmission does not create another message.
- Browser integration test written and attempted, but the system Chromium launcher could not locate its executable in this environment. UI and real W2UI interaction are therefore not verified in RC50. No throughput benchmark or Lua migration feature is claimed.

## RC49 validation

- PASS `tests/lua-port-rc49.mjs`: 104 Lua IR / generated-JS execution comparisons across 26 distinct buffer parameter names (ordinary, reserved and collision cases), bulk and selected-detail decoding, and zero/nonzero view offsets. Assertions cover native getters, text reads, subtree ranges, columns, helper calls and formal parameter binding; a renamed TCP PDU decoder also compiles and registers with its own buffer name.
- PASS 24 targeted Node regression scripts (see `../../../tests/results/rc49-node.txt`), including full generated Syslog comparisons and actual eight-frame worker PCAP, modular telemetry (3,072 comparisons), chunked reassembly (five matching PDU trees), exact signed/unsigned 64-bit values, worker and startup diagnostics, and 30,000-frame bulk UDP. Regenerated the 24 shipped migrations from retained Lua source without editing emitted JS; 23 complete, one guarded draft with unsupported constructs.
- No new browser UI or end-to-end performance benchmark in RC49. The browser executable remains unavailable in this environment. No Lua adapter, new per-packet copy or extra runtime code was added for buffer naming; the change is limited to generated symbols and helper parameter names. No claim that every possible Lua source is convertible.

## RC48 validation

- PASS `node tests/plugin-diagnostics-rc48.mjs ../out/PacketExplorer-v0.13.0-rc.47.html`: exact historical startup failure reproduced (`Plugin startup error: Cannot access 'coGroups' before initialization`) using RC47's actual startup and empty-capture reassembly/reset functions in source order. RC48 runs the same reset chain after initializing anomaly/correlation state. The Node harness stubs unrelated UI and storage bindings, not the reset chain.
- PASS same test: deliberately failing registration, packet, selected-detail and TCP-PDU callbacks report the correct JS source lines; real Syslog PCAP through worker decoder + column storage + actual diagnostics report builder records 8 matching frames, 7 intentional errors and 1 successful frame. Correct Lua scope semantics for `local groups = groups:gsub(...)` under migration. Results `../../../tests/results/rc48-startup-comparison.txt`.
- PASS 23 targeted Node regression scripts (`../../../tests/results/rc48-node.txt`), including conversion, 64-bit support, modular and chunked decoders, trees, worker, profiling, core and 30,000-frame bulk UDP. Browser regression `plugin-cold-start-browser.py` covers pre-persisted Lua and JS, post-startup PCAP imports and diagnostics; `js-dissectors-browser.py` now also checks TDZ source attribution and exported errors. Both are in CI. NOT RUN locally: Chromium executable missing (`/usr/lib/chromium/chromium`); see `../../../tests/results/rc48-browser.txt`. No fresh browser performance test or actual Wireshark validation.

## RC47 validation

- PASS tests/lua-port-rc47.mjs: 2,440 differential cases against Lua IR, native code shape checks (no parser or matcher in Syslog decoder, regexes outside decode), prepared static fallback vs dynamic pattern fallback, dollar/percent escapes, zero-length patterns, positions, frontier, balanced and backreference patterns, negative indices and byte classes.
- PASS tests/lua-port-rc46.mjs: 208 Lua/JS comparisons, 3,292 detail nodes, 18 golden string results, 8 PCAP worker frames, 3 filters, 3 unsupported guards and 2 runtime errors. The test reproduces the screenshot using a synthetic script, not the user's full source.
- PASS 19 targeted Node scripts (../../../tests/results/rc47-node.txt), including chunked TCP reassembly, modular telemetry, JS tree and worker, exact 64-bit values, and Lua budgets/semantics represented by prior targeted tests. PASS native Lua 5.4 compatibility shim and Syslog fixture cross-check. Regenerated integration and plugin examples without manual edits.
- Performance: tests/rc47-string-benchmark.mjs compares RC46 HTML with RC47 HTML using the actual decodeColumnBatch/psJsWorkerDecoder code in Node v24.24.0 on a 10,828,500-byte synthetic PCAP (100,000 frames, seven repeated Syslog payloads). Alternating order across three pairs after warmup. Timing includes decoding and column-batch creation; metadata preparation, verification, UI, disk and rendering excluded. Medians RC46 2,336.1 ms, RC47 737.4 ms (3.17×). All six runs produced the same SHA-256 over all decoded Syslog fields, status and Info/Protocol. Generated source size including retained Lua comments: 11,350 → 5,368 bytes. Raw runs and checksum: ../../../tests/results/rc47-string-benchmark.json. Performance is workload-specific; no full 200 MB import claim.
- NOT RUN: Chromium browser UI because no Chromium executable available in the environment. The existing browser test stays in CI; full suite, actual Wireshark/TShark and real W2UI not validated in this RC. Dynamic patterns and non-specialized operations still have bounded runtime helpers; no general Lua-to-JS compiler claim.

## RC46 validation

- Reproduced the reported screenshot using a newly reconstructed Syslog-text Lua sample: RC45 emitted seven unresolved issues, including “Expected buffer(offset, length)”, missing displayed_message, and downstream set_generated failure. RC46 produces zero unresolved issues for that reconstruction; the user's actual complete script was not supplied.
- PASS tests/lua-port-rc46.mjs: 208 Lua IR/generated JS packet comparisons, 3,292 exact normalized detail nodes, 18 golden string examples, 3 unsupported guards, 2 runtime error/budget cases; bulk and detail results equal within JS. Repeated fields are compared against the last occurrence in unframed Lua IR, with all JS occurrences independently asserted and matching trees. Actual PCAP frames go through decodeColumnBatch/psJsWorkerDecoder/column storage, all eight validated; three display filters validated.
- PASS tests/syslog-text-native-lua.py: all eight PCAP packets cross-checked against native Lua 5.4 with the exact embedded compatibility shim, including non-ASCII bytes, embedded NUL, empty data, repeated attributes, tab normalization and the 120-byte truncation. No actual Wireshark/TShark run.
- PASS CLI conversion, byte-identical result to shipped syslog-text.js. PASS 17 targeted Node scripts (../../../tests/results/rc46-node.txt) including modular telemetry, chunked framing, structured trees, worker path, RC45 64-bit support, Lua string/gmatch; PASS native Lua shim regression. Existing shim test extractor was fixed to account for the previously introduced Wasmoon stage marker.
- NOT RUN successfully: tests/syslog-text-browser.py (Chromium executable absent in this environment). Included in CI to exercise the real import, conversion/download, reimport, column/filter and selected-tree UI. No claim of browser validation, real W2UI, full suite or new 200 MB performance measurement.

## RC45 validation

- PASS `lua-port-rc45.mjs`: 42 differential cases, 67 registered fields (64 dynamic attributes), 1,020 matching detail nodes, column content, generated flags and byte ranges.
- PASS `lua-port-wide.mjs`: 14 differential cases across signed/unsigned boundary values and both communication directions, both endiannesses, exact trees, enum labels, generated field, exact numeric filters and 7 worker packets via bulk column transfer. Native BigInt values normalize to decimal strings. `lua-ir.mjs` also passed.
- PASS `attribute-wide-browser.py`: 14 packets, actual Lua import and UI conversion of both scripts, unmodified JS import, identical field and displayed Info/Protocol values, adjacent integers above 2^53 distinguishable in actual display filters, selected detail node. Results `../../../tests/results/rc45-attribute-wide-browser.json`.
- PASS 13 targeted Node test scripts (see `../../../tests/results/rc45-node.txt`), including earlier 6,600 comparisons updated to verify columns and optional separator behavior; modular and chunked browser integrations rerun successfully. Browser uses W2UI testdouble. No real Wireshark, Wasmoon, real W2Grid or 200 MB benchmark. Full suite not rerun.

## RC44 validation

- PASS `tests/js-tree.mjs`: all five expected PDUs, 116 normalized Lua/JS detail nodes, text, depth, keys, values, byte ranges, generated flags and expert group/severity. Direct API text, hidden and generated attributes, setLength and bulk/detail field equality. No returned detail tree during bulk.
- PASS `tests/chunked-tree-browser.py`: complete original Lua import, PCAP, real conversion UI, unmodified generated JS import, 5 PDUs, 17 fields, identical filter results and 5 byte-exact binary exports. First PDU: 38 DOM tree nodes identical after namespace normalization, expandable subtree, exact selected byte range. Results `../../../tests/results/rc44-chunked-tree-integration.json`.
- PASS `tests/js-tree-browser.py`: existing direct UDP/TCP JS example import and filters, nested packet detail, grid subtree collapse/expand, two-byte hex highlighting. PASS modular browser integration and original Lua generated-detail browser test. All browser tests used Chromium with W2UI testdouble. No real W2Grid, Wasmoon or Wireshark/TShark run.
- PASS 15 targeted Node scripts (see `../../../tests/results/rc44-node.txt`): five migration scripts, JS tree/dissectors/worker/profiling, Lua generated/compat/IR/native/buffers/enum. The full regression suite was not rerun.
- PARTIAL performance: `tests/rc44-tree-import.py --baseline ../ps_rc43/index.html --runs 2` completed first pair only; second pair exceeded 45-second environment timeout. Identical 199,880,024-byte capture and tree-capable worker code: RC43 9.289 s, RC44 6.331 s; 380,000 packets, 1,520,000 validated values each, zero fallbacks, 199,891,754 reader bytes per run. Both much slower than historical RC39; one paired run is not proof of speedup or no regression. No new plugin-free run. JSON `../../../tests/results/rc44-tree-import.json`.
- Limitations: selected PDU reconstruction can be expensive for long streams, IP reassembled datagram trees not yet integrated, no broad Wireshark TreeItem compatibility or unified translator/IR semantics.

## RC43 validation

- PASS original RC42 chunked integration reproduced with Compiled IR; the user's exact local failure was not reproduced in this environment. RC43 adds explicit PDU counts/error status and unsupported-engine handling.
- PASS `tests/chunked-strict-integration-browser.py`: load capture first, then activate Lua with strict 4096-step budget. 5/5 PDUs, 17 fields, 109 scalar values, 5 byte-exact exports, unchanged UI-converted JS, identical fields and filters. `../../../tests/results/rc43-chunked-strict-integration.json`.
- PASS `tests/chunked-engine-browser.py`: Wasmoon selection warning and Compiled IR recovery; application reassembly disabled/enabled diagnostics and restored five PDUs. Real Wasmoon runtime not executed.
- PASS `tests/telemetry-modular-integration-browser.py`: actual normal Lua import auto-recognizes `lib.binary.lua` as library; original modular entry and unmodified UI-generated JS produce identical fields and route diagnostics for 20 packets (10 UDP, 10 TCP), both TCP directions, two short packets; display filter validated. `../../../tests/results/rc43-modular-integration.json`.
- PASS 3,072 differential cases from `tests/lua-port-rc43.mjs`: standalone, modular, and module-derived field values; both transports/directions, short data, missing/cyclic modules. CLI batch linking verified.
- PASS 41 Node test scripts (engine comparison excluded), split into separate runs because the first run timed out during the lua-opt benchmark; lua-opt rerun completed. PASS existing `js-worker-browser.py` (20,000 packets + 10,000 failure-path packets). All browser tests used W2UI testdouble.
- NOT RUN: 200 MB import benchmark, real Wasmoon, real Wireshark/TShark, real W2Grid, full browser suite. No claim that the user's local failure is fully reproduced or fixed.

## RC42 validation

- PASS `tests/chunked-integration-browser.py`: 15 Ethernet/TCP frames, five full PDUs, two directions, two connections, split length header, combined messages, exact retransmission, out-of-order, sequence wrap, unknown TLV, invalid sample count and incomplete tail. 17 registered fields, 75 field entries and 109 scalar values per engine. All Lua and unmodified generated JS PDU fields and source frame IDs equal; five binary exports byte-exact. Registry, completion-frame diagnostics and display filters checked.
- PASS `tests/lua-port-rc42.mjs`: fixed/length-field variants and rejection of four unsupported patterns; original RC40/41 differential tests pass.
- PASS 40 Node correctness scripts (engine benchmark excluded); `../../../tests/results/rc42-node.txt`. PASS existing `decoder-diagnostics-browser.py` and `js-dissectors-browser.py`. Chromium with W2UI testdouble.
- Logs: `../../../tests/results/rc42-chunked-integration.json`, `rc42-chunked-browser.txt`, `rc42-diagnostics-browser.txt`, `rc42-js-browser.txt`.
- NOT RUN: real Wireshark/TShark, Wasmoon, real W2Grid, production TCP capture, full browser suite, new 200 MB performance measurement.

## RC41 validation

- PASS 21 `tests/lua*.mjs` scripts, including previous 6,600 and 2,560 differential comparisons and six guarded-draft checks. Log: `../../../tests/results/rc41-lua.txt`.
- PASS 2,048 new differential Lua IR / generated JS comparisons: four ASCII/numeric fields, stringz, named global and local procedural helpers, named dissector assignment, field-array aliases, both UDP port directions, two registered ports, short inputs. TCP route generation and framing guard, invalid raw function registration, static multiassignment and local forward declaration also verified. See `tests/lua-port-rc41.mjs`.
- PASS existing Chromium migration smoke test (W2UI testdouble): enum export/import/filter, source retention, trust opt-in. Log: `../../../tests/results/rc41-browser.txt`.
- Not tested: original user's Lua files, full browser/native regression suite, real W2UI, Wasmoon, production captures, fresh 200 MB performance benchmark. TCP framing is not inferred, nor are arbitrary global side effects or recursion supported.

## RC40 validation

- PASS 38 Node correctness scripts (engine benchmark excluded): `../../../tests/results/rc40-node.txt`.
- PASS 6,600 differential Lua-IR vs generated JS cases, 11 original entry plugins and an added helper fixture, 275 inputs per fixture in both port directions. Six expected error outcomes match; field values identical for other cases after excluding display columns. Expert message fields included. `../../../tests/results/rc40-port.json`.
- PASS 2,560 previous differential cases and six incomplete-draft cases, revised to test truly unsupported constructs.
- PASS two Chromium scripts with W2UI testdouble: migration export/import/filter with original enum and gmatch PCAPs, invalid-source retention, right-edge size alignment at 1360/1000/665 CSS pixels for mixed Lua/JS plugin rows without row overflow. `../../../tests/results/rc40-browser.txt`.
- Not tested: user's two original Lua scripts (not attached), real W2UI, Wasmoon, production captures, fresh 200 MB performance measurement, all browser tests. No decoder or bulk-load changes intended. Unsupported field-string patterns/unpack, ByteArray/subdissectors, modules/preferences and mixed TCP/UDP framing still produce guarded drafts.

## RC39 validation

Active JS-worker benchmark: five 380,000-frame imports, four numeric fields per frame, profiling off; 3.313 / 2.926 / 2.953 / 2.848 / 2.944 s (median 2.944 s). All 1,520,000 values per run verified, zero fallbacks or JS errors. Different synthetic UDP payload/port from the Syslog-only comparison; do not infer direct plugin overhead. Results: `../../../tests/results/rc39-js-import.json`; reproduce with `python tests/rc39-js-import.py`.

- PASS 37 Node scripts, including new `rc39-anomaly.mjs`: optimized and full anomaly scans produce identical counts and ordered findings for empty/reset inputs, sparse appended diagnostics, TCP RTT, TRDP cycle outliers/burst/tail silence and transaction timeouts. Existing standalone engine-comparison benchmark excluded.
- PASS 8 browser scripts: general browser, analysis settings, basic network, RC21 communication analysis, OPC UA, TRDP PDU/fragment completion, RC38 TCP reconstruction (8,000 PDUs), JS workers / simulated initialization failure. Logs: `../../../tests/results/rc39-node.txt`, `../../../tests/results/rc39-browser.txt`, `../../../tests/results/rc39-tcp-regression.json`.
- PASS 10 full 380,000-frame imports, five per version; no JS errors or worker fallbacks. Correct UDP destination and payload length for all frames. Measurements in `../../../tests/results/rc39-import.json`.
- Not tested: real W2UI, actual user captures, long live sessions, actual Wasmoon runtime, all browser tests, or RAM consumption. Large-TCP and TRDP performance not benchmarked. No new protocol or plugin API.

## RC38 validation

- PASS 36 Node.js correctness scripts (`../../../tests/results/rc38-node.txt`); separate existing engine microbenchmark not rerun to completion.
- PASS Chromium / W2UI testdouble: OPC UA, Decode As, PDU profiler, JS dissectors, initial JS-worker decoding and fallback, loaded-capture re-index (`../../../tests/results/rc38-browser.txt`).
- PASS 20,000 loaded frames across two captures, 13,332 matching sparse routes, bidirectional ports, repeated fields and exact global frame indices. Worker-only initialization failure on re-index: 20,000 affected frames receive explicit errors, no main-thread retry; disabling faulty plugin restores correct values.
- PASS 16,094 TCP frames / 8,000 PDUs in eight productive streams plus gap/conflict streams: out of order, exact overlap/retransmission, sequence wraparound, gap, conflicting overlap, ordered source-frame and field equality with serial output. Both native and custom framing regressions passed. `tests/rc38-tcp.py`.
- PASS 380,000-frame re-index benchmark, all values checked in four runs; 24 batches per parallel run, no worker errors. See results JSON and PERFORMANCE.md. TCP performance gain not established.
- Not tested: actual W2UI, real Wasmoon, large production TCP captures, long live sessions and browser/process memory. HTTP duplex and IP fragment payload reconstruction remain serial. TCP worker failure recovery uses the original serial core; the specific TCP worker crash case was not injected in the browser test.

## RC37 validation

- PASS `dissector-profile.mjs`: disabled path, outcome classification, separate stages, worker delta drain/merge, no duplicate counters.
- PASS `dissector-profile-browser.py`: 20,000 worker calls across two captures, main-thread calls, toggle off, reset, table, JSON export, simulated worker-registration failure (10,000 native fallback frames). Chromium / W2UI testdouble.
- PASS `dissector-profile-lua-browser.py`: decoded Lua calls, inspection does not double-count; two actual IR instruction budget errors recorded.
- PASS `dissector-profile-pdu-browser.py`: three control PDUs and variable framing, UDP/TCP filters and disable/reindex.
- PASS `js-worker.mjs`, `js-dissectors.mjs`, `lua-ir.mjs` targeted regressions.
- PASS `dissector-profile-import.py`: 380,000 worker-decoded packets each with profiling off/on; all 1,520,000 output values verified each run; 3.484/4.121 s; no fallbacks. See JSON measurements.
- Not tested: actual Wasmoon runtime, actual W2UI, long-term live capture, native protocol timing, full browser regression suite. Profile measurements exclude failed worker batches; existing diagnostics report failures. No guarantee for user hardware.

## RC36 validation

- PASS all 36 Node scripts (including engine microbenchmark): `../../../tests/results/rc36-node.txt`.
- PASS `js-worker.mjs`: 12,000 mixed frames, 7,273 matching calls; fast and general decoder, VLAN, fragments, route precedence, metadata, repeated fields, error atomicity and multi-batch column merge.
- PASS `js-worker-browser.py`: 20,000 frames across two captures, ordered global frame IDs and both port directions. 10,000 frames after a simulated worker registration failure retained native fields and received explicit JS error without main-thread retry. This is not a test of the actual 60 s timeout.
- PASS `js-dissectors-browser.py`: existing UDP and TCP PDU/reassembly filters, disable/reindex.
- PASS `js-worker-import.py`: single runs, 380,000 packets / 199,880,024 bytes, 2 workers, W2UI testdouble. Identical four numeric values per frame in both plugin modes (1,520,000 per run); worker 380,000 calls and zero fallbacks. 3.257 s baseline; 4.564 s JS main; 3.895 s JS worker. Reader bytes 399,782,074 → 199,891,754. `../../../tests/results/js-worker-import.json`. Measured before the capture-local worker setup failure flag correction; normal path unaffected.
- NOT tested: real W2UI, actual user capture, multi-hour live JS, plugin timing per route, large TCP/fragmented-IP reassembly, actual worker timeout, full browser regression suite. Stateless worker opt-in only; short capture, one-worker and re-indexing paths remain main-thread.

## RC35 validation

- PASS `lua-port.mjs`: 2,560 differential comparisons and six incomplete draft checks.
- PASS `lua-port-browser.py`: preview, download, trusted opt-in, enum filter and unparseable source retention (Chromium, W2UI testdouble).
- PASS offline CLI: valid and incomplete drafts, exit code 2 for incomplete migration.
- PASS targeted existing Node scripts: lua-ir, lua-opt, lua-native, lua-enum, lua-gmatch, js-dissectors, input-hardening.
- No new 200 MB end-to-end benchmark or real W2UI test. RC34 benchmark results remain historical.

# RC34 — High-performance JavaScript dissectors

- PASS all 33 Node regression scripts, including direct JS registration, bidirectional dispatch, repeated values, rejection/error handling, length/custom framing, atomic output on exception (`../../../tests/results/rc34-node.txt`).
- PASS Chromium plugin import disabled by default, explicit activation, three registered routes, 12-packet PCAP, seven packet/PDU display filters, split TCP PDU, two PDUs in one segment, reverse response, custom variable header and disable/reindex (`../../../tests/results/rc34-js-browser.txt`). Four complete TCP PDUs observed. W2UI testdouble.
- PASS existing Syslog/Lua route diagnostics and offline builder Chromium tests (`../../../tests/results/rc34-diagnostics-browser.txt`, `rc34-offline.txt`).
- PASS benchmark: 380,000 UDP packets / 199,880,024 bytes, all 1,520,000 emitted data values checked, 1,000 matches on final sequence filter. Two decode workers, zero fallbacks, no page errors, optional syslog/checksum disabled. Without JS: 3.121 s; with JS: 4.671 s (JS indexing 714.9 ms). `../../../tests/results/js-benchmark.json`. Single sequential browser measurements with testdouble, not isolated repeated timing. The benchmark predates final UI/diagnostics-only changes. No JS in native decode workers; enabled run reread the file (~399.8 MB total file reads).
- Not tested: actual W2UI or Wasmoon, large TCP/fragmented-IP JS workloads, live JS stream long-run, actual user plugin, third-party CSP configurations, browser memory/CPU isolation. The API executes trusted JS in the main thread; no watchdog. Existing reassembly limits apply. TCP framing errors are recorded in unified reassembly notes; diagnostics are frame-based rather than a PDU count.

# RC33 — IR budget and Wasmoon loading

- PASS 32 Node scripts, including selectable-budget and mocked Wasmoon-loader tests. `../../../tests/results/rc33-node.txt`.
- PASS Chromium UI budget selection, simulated CDN failure, local Blob runtime selection with a fake LuaFactory, and switching back to IR; W2UI testdouble. Also generated-field and offline-build browser tests passed.
- BLOCKED actual Wasmoon smoke: browser localhost navigation ERR_BLOCKED_BY_ADMINISTRATOR; CDN DNS resolution also unavailable in container. Local authentic Wasmoon JS/WASM execution is not verified. No performance rerun.

# RC32 — Generated Lua TreeItems

- PASS all 30 Node scripts; nine new checks for generated metadata, explicit nil range, boolean false, method chaining, two UDP directions and three compiler options. `../../../tests/results/rc32-node.txt`.
- PASS Chromium plugin import, bidirectional decoding, generated detail without byte range and filter, W2UI testdouble. `../../../tests/results/rc32-generated-browser.txt`.
- Not tested: actual user plugin, real W2UI, or 200 MB performance. Native bulk PCAP decode unchanged. No general changes to unknown identifiers or nil handling.

# RC31 — Syslog and decoder registration diagnostics

- PASS all 29 Node scripts; 21 explicit UDP 9999 direction/fallback cases, eight structured-data fixtures with field filters and worker-column parity. Existing basic protocol tests passed. `../../../tests/results/rc31-node.txt`.
- PASS Chromium (W2UI testdouble): registered Lua route and accepted state, native/lua route counts, rejected vs no fields, first reason, JSON diagnostic export, five Structured Data display filters. `../../../tests/results/rc31-diagnostics-browser.txt`.
- PASS synthetic 380,000 packet / 199,880,024 byte import: 3.348 s elapsed, 3.300 s app load, two workers, zero fallbacks/errors. No active Lua plugins or Decode As mappings; optional Syslog/checksum disabled. `../../../tests/results/rc31-syslog-380k-default.json`. This measurement preceded the final registration-table-only UI change.
- Not tested: user's original payload, large enabled Syslog/Structured Data workload, real W2UI, complete RFC conformance, all plugin failure states in browser. TCP Syslog framing not implemented.

# RC30 — Lua gmatch and generic iterators

- PASS 21 semantic cases and 3 failure/limit cases in three compiler modes, with repeated packet decoding; includes the user's literal spaced pattern, tab-separated values, empty matches, captures, iterator state and control, break/return and string methods.
- PASS all 29 Node test scripts (initial 20-case gmatch run; the additional literal spaced-pattern case passed separately).
- PASS Chromium plugin import and two display filters using the bundled synthetic three-packet PCAP and W2UI testdouble; no Wasmoon requests or page errors.
- Not measured: 200 MB performance, real W2UI, or the user's complete original dissector. No changes to the native PCAP bulk decoder.

# RC29 — Lua buffers and standard constructor compatibility

- PASS 54 targeted checks in default, generic and optimized-only modes (`tests/lua-buffers.mjs`). New plugin and fixture are synthetic; covers multiple assignment/return, enum labels, read-only ByteArray, IPv6, Lua subdissectors and raw data detail fallback.
- PASS all 28 Node scripts (`../../../tests/results/rc29-node.txt`).
- PASS original Wiki Trivial Protocol test (21 compatibility checks including original example) and Chromium plugin import, bidirectional UDP, filters and details (`rc29-wiki.txt`, `rc29-buffers-browser.txt`). W2UI testdouble, no Wasmoon/page errors. Wiki source is not redistributed.
- PASS 380,000 packet synthetic UDP syslog import, 199,880,024 bytes, 3.053 s elapsed / 2.988 s app import, 2 workers, zero fallbacks/errors. No active Lua plugins; optional Syslog/checksum disabled (`rc29-syslog-380k-default.json`).
- Not verified: real W2UI, large Lua-enabled captures, wider external corpus or actual Wireshark/TShark parity. Only the original Trivial example was externally sourced; broader examples (including MultiProto) still need native dissector and other APIs. No support for mutable ByteArray, Field.new, TCP desegmentation or full Lua semantics.

# RC28 — Wireshark Lua compatibility

- PASS 21 compatibility checks including the unmodified Wireshark Wiki Trivial Protocol example in generic, optimized and native-selection modes (the example uses generic/optimized IR); 18 bundled checks without external source. `../../../tests/results/rc28-wiki.txt`.
- PASS all 27 Node scripts (`../../../tests/results/rc28-node.txt`), including native differential regression. Column conversion parity corrected during development.
- PASS Chromium plugin import/activation for own example and original Wiki example; bidirectional UDP, numeric filter, original text output and byte highlighting, no Wasmoon/page errors. W2UI testdouble (`../../../tests/results/rc28-compat-browser.txt`).
- PASS 380,000 packet synthetic UDP syslog import, 199,880,024 bytes, 3.328 s elapsed / 3.270 s app import, 2 workers, zero fallbacks/errors. No Lua plugin active; optional Syslog/checksum disabled. W2UI testdouble (`../../../tests/results/rc28-syslog-380k-default.json`).
- Real Wireshark/TShark parity across external dissectors, real W2UI, long-running Lua decoding and 200 MB with a Lua plugin active not verified. Other official Wiki examples (postdissector/chained dissector) remain unsupported.

# RC27 — Lua IR enum mappings

- PASS 45 enum checks across three compiler modes (`tests/lua-enum.mjs`): numeric, signed, hex, boolean, bitmask, little endian, explicit value, direct Lua table lookup, unknowns, empty labels, snapshot behavior, short packets, safe 64-bit values and invalid/colliding registrations.
- PASS all 26 Node scripts (`../../../tests/results/rc27-node.txt`).
- PASS Chromium `tests/lua-enum-browser.py`: five synthetic packets, seven numeric/text filters, plugin disable/re-enable, no page errors or Wasmoon requests; W2UI test double. Initial test expectation for the fourth packet was corrected to include its false Ready bit.
- Not measured: 200 MB end-to-end import or high-volume enum plugin overhead in RC27; no change to the native PCAP bulk decoder. Real W2UI and user capture remain unverified.

# RC26 — TRDP PD PDU filter correction

- PASS `tests/trdp-pdu-browser.py`: original demo XML and TRDP analysis capture, 42 identical frame IDs for `trdp.data.c1001.speed` and `pdu.trdp.data.c1001.speed`, scaled/raw value equality, numeric and existence filters; complete UDP, truncated PD, IPv4 fragment completion, plugin removal/re-enable, fast mode. Chromium with W2UI double.
- PASS all 25 Node test scripts (results/rc26-node.txt) and Decode As browser regression.
- PASS analysis-settings browser regression after correcting its stale count of disabled analysis options (9 → 10, checksum option introduced in RC18).
- PASS synthetic 380,000 packet / 199,880,024 byte syslog test: 3.616 s elapsed, 3.550 s app load, 2 workers, zero fallbacks/errors, no mappings active, optional Syslog/checksum validation off. New TRDP PDU pass 0.1 ms in that run (no TRDP packets).
- Not verified: user capture, real W2UI, memory/performance for large TRDP XML captures, IPv6 fragmentation, and all live/append scenarios. This change covers UDP TRDP PD, not every UDP protocol or TCP TRDP MD.

# RC25 — Decode As correction

- PASS all 25 Node test scripts, including 63 direction cases across 21 protocol/transport combinations, invalid/no payload, Data and standard-vs-explicit port precedence; column batch parity.
- PASS Chromium Decode As browser test (actual two workers, W2UI double); source-only display filter, loaded capture refresh and reset, segmented Modbus/OPC UA.
- PASS 380,000 packet / 199,880,024 byte synthetic syslog test: 3.705 s elapsed, 3.637 s app import, zero fallback/errors, no mappings active, optional Syslog/checksum validation off.
- Not verified: user capture, real W2UI, all protocols through browser UI individually, throughput with active mappings on all packets. Status is packet-level, not a final reassembly verdict.

# RC24 — Decode As

- PASS all 25 `tests/*.mjs` (see `../../../tests/results/rc24-node.txt`). New test covers alternate ports, real transport header fields, Modbus direction and reassembly, explicit Data, rule ordering, disabled/invalid/duplicate rules and column-store parity.
- PASS `tests/decode-as-browser.py`: 1,017 records, 2 actual decode workers, settings editing, loaded-source re-decode, DNS display filter/details, segmented OPC UA and Modbus, local settings persistence and reset. W2UI test double.
- PASS `tests/workspace.py`: existing workspace and bidirectional time navigation roundtrip (W2UI double); no Decode As mapping in this workspace fixture.
- PASS `python tests/syslog-load.py --count 380000 --frame-size 510 --direct`: 199,880,024 bytes / 380,000 records, 3.267 s elapsed (3.222 s app import); 2 workers, zero fallbacks/errors, no custom mappings, standard analyses on, optional Syslog text/checksum validation off. See results/rc24-syslog-380k-default.json.
- Not verified: real W2UI, reference hardware, multi-hour live captures, full browser regression suite, performance with mappings targeting all packets, and every individual protocol/mapping combination.

# RC23 — Stability and feature freeze

Local tests executed against RC23:

- `tests/websocket-wrapper.py`: POSIX stdin pipe remains open and idle, exact binary transmission, disconnect exits server within 5 s.
- `tests/live-stability.py`: real local WebSocket / Chromium with W2UI double, 5,000 + 2,000 packets, 2 MiB redundant receive blocks released; byte-exact full download. Forced packet cap of 5 records, valid prefix drained and exported byte-exact, receive error retained. No page errors.
- `tests/websocket-source.py`: snapshots, mixed-endian PCAPNG, invalid text, manual stop, one-byte messages, byte-limit rejection.
- All `tests/*.mjs` passed. Five browser scripts (append, continuous, live controls, live views, RC22 filter/expert) passed. See results/rc23-node.txt and results/rc23-browser.txt.
- `python tests/syslog-load.py --count 380000 --frame-size 510 --direct`: 199,880,024 bytes, 380,000 packets, 3.352 s elapsed (3.295 s app load), two workers, zero fallbacks/errors, W2UI double; optional Syslog text and checksum validation off. See ../../../tests/results/rc23-syslog-380k-default.json.

Not verified: real W2UI (prior local network gate blocked), actual peak process memory, multi-hour live traffic/WSS, Windows pipe cancellation, real industrial captures and user reference hardware. Per-session bounds do not cap total app RAM; no ring buffer or backpressure protocol. No public release yet.

# RC22 targeted checks

- PASS rc22-browser.py: Chromium with W2UI test double; protocol filter catalog, payload field search, insertion, substring autocomplete, 54 available expert rules, grouped findings, context-menu filter returns frame 7.
- PASS rc21.mjs, filter-rc17.mjs (40 valid/8 invalid), bulk-udp.mjs (30,000 records), core.mjs, basic-network.mjs, standard-headers.mjs, industrial.mjs, industrial-analysis.mjs, opcua.mjs, input-hardening.mjs (50), lua-native.mjs (6,895), lua-opt.mjs (4,649), lua-bitops.mjs (32/4 in three modes).
- 199,880,024 bytes / 380,000 UDP records: 3.796 s wall clock, 3.7325 s import; two workers, zero fallbacks/errors, standard analyses enabled, optional Syslog text/checksums off; W2UI test double. No direct comparison with user hardware. The new expert scan is excluded from import and has not been separately benchmarked at this size.
- BLOCKED real W2UI smoke: localhost navigation ERR_BLOCKED_BY_ADMINISTRATOR; CDN DNS resolution unavailable; no cached upstream W2UI assets. No real-library verification, no real captures or full suite rerun. See ../../../tests/results/rc22-*. The public release gate stays open.

# RC21 targeted checks

- PASS rc21.mjs: handshake RTT, previous-send interval, spurious retransmission, keep-alive/ACK, reused tuple, supervision TLVs, MRP/PD gaps, capture isolation and cycle override.
- PASS rc21-browser.py: Chromium with W2UI test double, actual TCP/supervision display filters and MRP/TRDP view (40 ms observed interval, 30 ms excess over 10 ms nominal).
- PASS core.mjs, industrial-analysis.mjs, industrial-analysis-browser.py, bulk-udp.mjs (30,000 records).
- 199,880,024 bytes / 380,000 UDP records: 3.079 s wall-clock, 3.025 s application import, two workers, zero fallbacks/errors. Standard analyses on, optional Syslog text and checksums off. See ../../../tests/results/rc21-syslog-380k-default.json. Not real W2UI or a direct hardware comparison.
- Limitations: synthetic fixtures, no real-grid test, no sender-internal RTO or proven communication outage, no complete supervision profile coverage/timeout analysis, no full regression suite rerun.

# RC20 targeted checks

- PASS industrial-analysis.mjs: 20 synthetic frames, PRP/HSR pair matching, 65535→0 wraparound, missing/duplicate candidates, size mismatch, capture isolation, row cap, PTP requester identity/transport nibble/one-step/correction, MRP transitions, LLDP withdrawal and interface isolation.
- PASS industrial-analysis-browser.py: Chromium, W2UI test double; four new views, pair-window changes, related-frame button, topology canvas, search, no page errors.
- PASS industrial.mjs, industrial-browser.py, core.mjs, basic-network.mjs, filter-rc17.mjs, opcua.mjs, standard-headers.mjs, bulk-udp.mjs (30,000 records), input-hardening.mjs (50 cases), lua-native.mjs and lua-opt.mjs.
- Synthetic 199,880,024-byte / 380,000-record UDP Syslog capture: 3.479 s wall-clock, 3.424 s application import, two decode workers, zero fallbacks/errors, normal analyses enabled, optional Syslog text and checksums disabled. Chromium with W2UI test double. See ../../../tests/results/rc20-syslog-380k-default.json. Not a real-W2UI benchmark or direct hardware comparison.
- Limitations: pair candidates are based on observed identity/sequence/window, not payload comparison; no multi-capture clock alignment for these views, no confirmed loss/outage duration or absolute PTP offset/path delay, no actual physical LLDP adjacency reconstruction, and no new TCP keep-alive/spurious retransmission algorithm. New analyses tested with synthetic capture only. Release gates remain open.

# RC19 targeted checks

- PASS industrial.mjs: thirteen synthetic frames, STP/RSTP, LACP, MRP, DCP, HSR/PRP, SNMP, PTP, Modbus TCP; indexed members, split PDU, transaction events, bulk parity, every shorter capture prefix and display filters.
- PASS industrial-browser.py: Chromium with W2UI test double; actual filters, indexed SNMP values, Modbus reassembly, Modbus/SNMP transaction analysis and Industrial Network Observations view.
- PASS basic-network.mjs, filter-rc17.mjs, opcua.mjs, standard-headers.mjs, bulk-udp.mjs (30,000 records), core.mjs, input-hardening.mjs (50 cases), lua-native.mjs (6,895 comparisons), lua-opt.mjs (4,649 comparisons).
- 199,880,024 bytes / 380,000 UDP records: 3.204 s wall-clock including test-double grid; 3.155 s application import, two workers, zero fallbacks/errors. Standard analysis options active, optional Syslog text and checksums disabled. See ../../../tests/results/rc19-syslog-380k-default.json. Measurement before final industrial-only alias and observation-view changes; normal UDP path unchanged by those changes.
- No real W2UI benchmark, external capture conformance test, dedicated MSTI fixture, full PRP/HSR supervision/duplicate analysis or physical topology reconstruction. No claim of complete Wireshark equivalence.

# RC18 targeted checks

- PASS standard-headers.mjs: nine-frame multi-section PCAPNG fixture, both metadata parsers, VLAN, DSCP/ECN, TCP flags and raw sequence, stream timing, correct/bad/absent/truncated checksums, filter expressions.
- PASS standard-headers-browser.py: Chromium with W2UI test double, actual header display filters, interface metadata, optional checksum toggle and packet detail.
- PASS bulk-udp.mjs (30,000 records), basic-network.mjs and basic-network-browser.py, filter-rc17.mjs and filter-rc17-browser.py, core.mjs, input-hardening.mjs (50 checks), opcua.mjs (20 service bodies), lua-native.mjs (6,895 comparisons) and lua-opt.mjs (4,649 comparisons). Some regression tests ran before final metadata cache/declared sequence-length fixes; final bulk and new header tests rerun.
- Final 199,880,024-byte / 380,000-record synthetic PCAP: 2.998 s application import time, 3.041 s wall time including display, actual Chromium, two workers, zero fallbacks/errors, all prior default analyses enabled, optional Syslog text and checksum validation disabled. W2UI test double, not real grid. See ../../../tests/results/rc18-syslog-380k-default.json. User hardware, PCAPNG persistent sidecar browser workflow and large test with validation on remain unverified.

# RC17 targeted checks

- PASS filter-rc17.mjs: 40 filter semantic cases, 8 invalid expressions.
- PASS filter-rc17-browser.py: actual Chromium, W2UI test double; raw frame/protocol/data/payload/slices, TCP PDU, numeric and field comparisons, color rule, original OPC UA indexed path/detail tests.
- PASS basic-network.mjs and basic-network-browser.py; OPC UA service tests; 30,000-record bulk parity test.
- 199,880,024 bytes / 380,000 UDP Syslog records: 2.735 s import, 2.776 s wall time; two workers, zero fallbacks/errors, optional Syslog text decoder off. Measured before final HTTP retained-PDU lookup and raw named-filter validation adjustments; those do not affect unfiltered import. Actual W2UI rendering and real capture not tested. Reassembled IP raw field not separately exercised in browser. No full Wireshark compatibility claim.

# RC16 targeted checks

- PASS `basic-network.mjs`: 17 frames, compressed DNS, DNS RR associations, DHCPv4/v6, IGMPv3, ARP, ICMPv6 ND, MLD, LLDP, mDNS/LLMNR, every prefix truncation, worker bulk-column parity and DNS split TCP PDU; Syslog RFC5424 sample and default-off.
- PASS `basic-network-browser.py`: real Chromium with W2UI test double, indexed filters and details, DNS transaction links, reassembled DNS and optional Syslog enable/disable, RFC3164/5424 UDP test capture.
- PASS `analysis-settings.py`: Fast mode and all-on restore, Open/Append/cancel.
- PASS `bulk-udp.mjs`: 30,000 mixed records. PASS `opcua.mjs`: 20 services and indexed fields. PASS `lua-bitops.mjs`: 32 semantics + 4 errors, three modes. PASS `input-hardening.mjs`: 50 checks. PASS `core.mjs` (HTTP / SOME-IP framing).
- Synthetic 199,880,024 bytes / 380,000 UDP Syslog frames: 3.769 seconds via Open directly, 2 workers, zero fallbacks or page errors, all pre-RC16 analysis options enabled, new optional Syslog decoding disabled; see `../../../tests/results/rc16-syslog-380k-default.json`. Benchmark before final DHCP indexed-path correction and help edit, which do not alter common import path. Actual W2UI rendering, user hardware and capture, and full-performance run with optional Syslog enabled not tested. No claim of full Wireshark protocol coverage or complete decoder regression suite.

# RC15 targeted checks

- PASS `lua-bitops.mjs`: 32 semantic cases and 4 error cases in three compiler modes.
- PASS `lua-ir`, `lua-native` (6,895 comparisons), `lua-opt` (4,649 comparisons), `lua-for`, `lua-field-array`, `lua-ipairs`, `lua-while-repeat`, `lua-pairs-length`, `lua-table`, `lua-worker`, `lua-string` (58 semantics + 18 errors), `core`, `input-hardening` (50 checks) and `bulk-udp` (30,000 records).
- PASS `opcua.mjs`: 20 service bodies and truncations, nested Variant arrays, correlated indexed WriteRequest values, per-result StatusCodes and indexed display predicates.
- PASS `opcua-browser.py` and `payload-ua-browser.py`: Chromium with W2UI test double, indexed packet details, TCP/UDP payload text, hex, existence and Boolean filters on file-backed captures.
- Synthetic 199,880,024-byte PCAP, 380,000 UDP syslog packets: 4.633 seconds wall clock via Open directly, all analysis features enabled, 2 workers, zero fallbacks and page errors; 380,000 displayed. Measured before final help/validation/IR export edits, which do not modify the import path. W2UI test double, not real grid rendering; user's capture and hardware not tested. See `../../../tests/results/rc15-syslog-380k-full.json`.
- No real OPC UA server capture, full Lua 5.4 compatibility or actual W2UI release-gate claim.

# RC.11 targeted checks

- PASS `lua-while-repeat.mjs`: 17 semantics cases, 14 failure/limit cases, load-time dynamic fields and three-packet PCAP fixture in three compiler modes.
- PASS `lua-ir.mjs`, `lua-for.mjs`, `lua-field-array.mjs`, `lua-ipairs.mjs`, `lua-native.mjs` (6,895 differential cases), `lua-opt.mjs` (4,649 differential cases), `bulk-udp.mjs` (30,000 records).
- Browser, actual W2UI and 380,000-record wall-clock benchmark not rerun.

# RC.10 targeted checks

- PASS `lua-ipairs.mjs` (13 semantics cases, 7 failure/limit checks, load-time fields and PCAP fixture in three compiler modes).
- PASS `lua-for.mjs`, `lua-field-array.mjs`, `lua-ir.mjs`, `lua-native.mjs` (6,895 differential cases), `lua-opt.mjs` (4,649 differential cases), `bulk-udp.mjs` (30,000 records).
- Browser, actual W2UI and 380,000-record wall-clock benchmark not rerun.

# RC6 checks

- `node tests/opcua.mjs`: PASS — 20 complete synthetic service bodies, all prefix truncations, typed values, statuses, notification, chunks and policy gating.
- `python tests/opcua-browser.py`: PASS — Chromium + W2UI test double, 12 synthetic packets, automatic None policy, split TCP headers and chunks, WriteRequest value and WriteResponse status, display filter.
- `node tests/core.mjs`: PASS.
- `node tests/bulk-udp.mjs`: PASS (30,000 records, bulk/dictionary handling).
- Existing browser regression: PASS before final Info-column/field alias tweaks.
- No real OPC UA server capture, actual W2UI rendering benchmark or 380k timing rerun for RC6.

# RC.4 performance tests

Synthetic 199,880,024-byte classic PCAP with 380,000 UDP syslog packets; Chromium 144, two actual decode workers, W2UI test double, direct import. Full analysis: 4.323 s; Fast mode: 2.461 s. All 380,000 records in view, UDP destination and data length checked, no page errors or worker fallbacks. 30,000 mixed UDP/fragment/native-port rows compared against reference decode. Actual W2UI rendering, original user capture and target PC remain unverified. See ../../../tests/results/rc4-syslog-380k-*.json.

# RC.3 targeted regression

All eight Node test scripts passed (including 50 input-hardening tests and 11,544 compiler comparisons). Chromium with W2UI test double: protocol browser, workspace, continuous WebSocket, live views, and new analysis-settings regression passed. Actual W2UI / Wasmoon, Windows and the user’s 200 MB capture remain unverified. Historical reports below refer to their respective releases.

# RC.2 local regression — 2026-12-14

Eight Node scripts, native Lua 5.4 shim, and eight browser scripts completed successfully. See [Node log](../../../tests/results/rc2-node.txt) and [browser log](../../../tests/results/rc2-browser.txt). Includes 50 input-hardening checks, 4,649 IR and 6,895 native differential cases, workspace and four WebSocket suites. Browser tests still substitute W2UI; the offline assembly test uses a mock. No actual W2UI, Wasmoon, Windows, WSS, real-world sustained load or GitHub Actions success is asserted. Performance results from preview.9 remain historical, not remeasured here.

# RC.1 verification — December 14, 2026

Executed locally on the RC.1 source, not a certification:

- `node tests/input-hardening.mjs`: **50 checks**, including positive controls; malformed PCAP/PCAPNG headers and lengths, Lua aggregate/AST bounds, ZIP local/central conflicts, duplicate/overlapping ranges, CRC and malformed descriptors, deflate expansion limit, valid stored/deflated/directory entries. Deterministic cases, not exhaustive fuzzing.
- `node tests/core.mjs`, `multicast.mjs`, `http-websocket.mjs`, `lua-worker.mjs`, `lua-ir.mjs`, `lua-opt.mjs`, `lua-native.mjs`: pass. Lua worker uses a test double; 4,649 IR and 6,895 three-path native comparisons match.
- `python tests/lua-shim.py`: native Lua 5.4 pass.
- `python tests/browser.py`, `workspace.py`, `lua-ir-browser.py`: pass with Chromium and W2UI/LocalStorage test doubles. Protocol fixture 75 packets; workspace 62 packets.
- `python tests/websocket-source.py`, `websocket-append.py`, `websocket-continuous.py`, `websocket-live-views.py`: pass with actual loopback WebSocket and Chromium, W2UI test double. Continuous TCP/IPv4/IPv6/TRDP, plot refresh and workspace export/restore remain intact.
- `python tests/offline-build.py`: pass using embedded synthetic JS/CSS assets and `set_content`, no external HTTP(S) requests, 17-packet import, legacy backend blocked. Actual W2UI assets were unavailable; both direct file:// and localhost page navigation were blocked by the environment's browser policy. The test is not a real offline integration test.
- Not performed for RC.1: actual W2UI/Wasmoon test, WSS, Windows browser, real capture equivalence to Wireshark, sustained load, fresh large-capture benchmark, full security audit. Previously recorded Preview.9 million-packet benchmarks are historical, not remeasured RC.1 figures.
- `tests/w2ui-real.py` and manual `release-integration.yml` are prepared, not executed. No GitHub repository was created or CI run remotely.

## Preview.12 — Continuous logical live capture

Executed locally on the final HTML (Chromium, real loopback WebSocket, W2UI stub):

- `websocket-append.py`: PCAP 5+12 and PCAPNG 5+6+6 packets, exactly one logical capture per connection, continuous source frame numbers, original section/interface keys (0:1, 1:1), mixed endian sections and nanosecond resolution, exact original source bytes, retained display filter, normal file Time Explorer unaffected.
- `websocket-continuous.py`: 23 packets over two chunks (8+15); IPv4 and IPv6 datagrams change from Incomplete to Complete (2 fragments each); reassembled HTTP body `Wikipedia`, WebSocket text `Hello`, TRDP ComID 1001 with a 15 ms cycle sample across chunks; pause while receiving, resume using the open communication timeline, byte-exact raw packet access, no page errors.
- `websocket-live-views.py`: 17 packets (4+4+4+5); open signal and dashboard redraw, follow time range, final flush even while paused, live workspace contains one byte-exact capture; restored in fresh session with comment and reference.
- `websocket-source.py`: snapshot, mixed-endian PCAPNG, manual stop, invalid text, buffer limit and one-byte messages pass.
- Core/module syntax checks, core, multicast, HTTP/WebSocket, mocked Lua worker, Lua IR, native Lua shim, 4,649 IR differential comparisons, 6,895 three-path native comparisons, protocol browser, workspace and modular Lua browser tests pass.
- Limitations: global analyses rebuilt after each append, additional memory for original received bytes and model, no rolling retention or sustained-load timing test. Modal dialogs other than the three live plots postpone updates. Live annotations are session/workspace-only. Actual W2UI, Wasmoon and WSS integration remain open. No claims of real-time guarantees.

## Preview.11 — WebSocket live append

- `python tests/websocket-append.py`: real local WebSocket in Chromium with W2UI stub. PCAP received in two chunks (5 + 12), PCAPNG in three (5 + 6 + 6), no Time Explorer interaction; original timestamps and frame lengths match, including mixed-endian sections and a second interface with nanosecond timestamp resolution. Incomplete trailing bytes excluded; byte-exact full PCAP download; display filter retained; manual file import still opens Time Explorer; zero page errors. Re-run after final UI changes passed.
- `python tests/websocket-source.py`: existing snapshot, clean-close import, stop, buffer limit and invalid message regression passed.
- Core/module syntax checks, core, multicast, HTTP/WebSocket, Lua IR, 4,649 IR differential comparisons, 6,895 native differential comparisons, protocol browser, workspace and modular Lua browser passed.
- Each chunk is a separate capture, so cross-chunk transport/application reassembly is not guaranteed. Global analyses may rerun after each chunk. No continuous chart refresh, rolling buffer, sustained throughput or real W2UI/WSS test in this version. Tests use synthetic captures.

## Preview.10 — WebSocket source

Local Chromium test with real loopback WebSocket and W2UI stub: `python tests/websocket-source.py` passed. Five-packet snapshot during reception, final 17-packet PCAP and byte-exact download; 17-packet mixed-endian PCAPNG with two trailing bytes excluded; manual stop with two complete packets and seven trailing bytes; text rejected and buffer limit enforced; one-byte input across allocation boundaries; no page errors. Existing `python tests/browser.py` also passed (75 packets). Syntax checks of core and module passed. WSS, real W2UI and remote networks not tested. No continuously updating packet grid.

# Verification report — 0.13.0-preview.9

Executed locally in the development environment:

### Preview.9 workflow regression

- Core, multicast, HTTP/WebSocket, mocked Lua worker, Lua IR, native Lua 5.4 shim, 4,649 IR differential cases, 6,895 three-path native comparisons, protocol browser (75 packets), workspace (62 packets), modular Lua browser passed.
- Chromium 144, synthetic UDP fixtures at 10,000, 100,000 and 1,000,000 packets, two decode workers, no fallback, no page errors. Every alternating filter checks visible counts, exact time deltas and removal of displayed fields from hidden frames. All-view restoration and timeline packet counts checked.
- Additional 10,000-packet / 80-stream case: 63 automatic tracks plus annotation track, 17 omitted; virtual field transitions displayed → global → displayed → removed pass.
- See PERFORMANCE.md for actual measurements. W2UI mock remains in use; real GUI and Wasmoon integration pending. 10M packets not tested.

### Preview.8 native fixed-layout regression

- 6,895 three-way differential cases (each compared against generic and optimized IR), zero differences. All 18 field kinds, endian variants, subarray offsets, short captures, masks, guards, error line messages, selected column expressions, helper inlining, unsupported shapes and bounded-plan fallback.
- `node tests/lua-native.mjs`, Node v22.16.0: 100,000 calls per path, five alternating rounds after 20,000 warm-up calls. Median generic 747.058 ms; optimized 571.890 ms; native 122.342 ms. Checksum 4,200,000 per round/path. Isolated decoder timing; no Wasmoon or full capture comparison. Timing varies by environment.
- Core, multicast, HTTP/WebSocket, mocked Lua worker, Lua IR, native Lua 5.4 shim, 4,649-case IR differential regression, modular Lua browser, 75-packet browser protocol smoke and 62-packet workspace passed. Modular browser test verifies the native plan in the IR export and decoded values. Real W2UI and Wasmoon remain unverified.

### Preview.7 optimization regression (historical measurements)

- 4,649 differential packet cases: optimized vs generic IR, identical results including errors. Tests cover all 18 field kinds, byte order, fixed integer/float reads, subarray offsets, aliases, dynamic ranges, call fallbacks, constant folding, bounds, and instruction budget exhaustion.
- `node tests/lua-opt.mjs`: 5 alternating timed rounds, 100,000 modular telemetry decodes per path per round, after 20,000 warm-up decodes per path. Node v22.16.0. Generic median 603.742 ms, optimized median 495.086 ms (1.219x throughput, ~18.0% less elapsed time). These are isolated decoder calls, not file import, UI, or a Wasmoon comparison. Timing varies by environment. Six fixed-range specialization sites in the modular example.
- Core, multicast, HTTP/WebSocket, mocked Lua worker, Lua IR, native Lua 5.4 shim, browser protocol smoke (75 packets), modular Lua browser, and workspace (62 packets) regression tests passed. Browser tests still use a W2UI mock. Real W2UI / Wasmoon integration remains unverified.

### Earlier and repeated regression coverage

| Test | Result |
|---|---|
| JavaScript syntax checks | Passed during development |
| Core HTTP chunk framing incl. all truncated prefixes | Passed |
| HTTP malformed framing / conflicting length | Passed |
| SOME/IP-TP complete, missing, overlapping segments | Passed |
| TRDP MD multiple repliers, repeated reply, pending/timeout | Passed (core) |
| Chromium smoke test with 75 synthetic original packets across four capture files | Passed |
| PTP Ethernet/UDP and NTP decoding and source discovery | Passed |
| Two timing sources yield -125 ms expected correction | Passed |
| Corrected signal timestamps match | Passed |
| Clock monitor (four source groups) | Passed |
| Time window transferred to signal timeline | Passed, [0,4] s |
| SOME/IP-TP completion and incomplete detection | Passed |
| TLS ClientHello SNI across two records | Passed, example.test |
| OPC UA plaintext MSG body across two chunks | Passed, encoding ID 631 |
| OPC UA MSG assembly disabled before opt-in | Passed |
| TCP SACK coverage | Passed, 10 covered / 10 unsacked bytes |
| HTTP HEAD response followed by chunked response | Passed; one body, 9 bytes `Wikipedia` |
| WebSocket handshake accept, masks, continuation, ping and binary message | Passed; `Hello`, ping `?`, binary 00 01 |
| Wrong accept, extensions, wrong mask, invalid UTF-8, malformed control and truncated frames | Passed (core) |
| IGMPv3 two group records with distinct source lists | Passed, group/source association and search |
| OPC UA readable service name | Passed, ReadRequest (631) |
| Display filter for reconstructed WebSocket opcode | Passed; one original completion frame |
| Reconstructed HTTP body download | Passed, byte-for-byte |
| Unhandled JavaScript errors during smoke test | None observed |

## Not validated by this suite

Real W2UI and Wasmoon integration; Windows file:// behavior; real OPC UA encrypted and diverse service traffic; production SOME/IP profiles; real multi-replier TRDP captures; long-duration PTP with sequence wrap; large captures; full regression of every older feature; fuzzing; all browser/storage APIs. This is a focused smoke/unit suite, not a comprehensive release certification.

The CDN fetch attempt failed with DNS resolution error in this environment. No claim is made of a real W2UI or Wasmoon regression test. Tests use an injected W2UI test double and simulated LocalStorage.

## Preview.4 workspace regression

Executed locally in Chromium with the same W2UI test double and simulated LocalStorage, using three embedded fixtures. Two 23-packet captures were synchronized by NTP with −125 ms correction. A third 17-frame capture was restricted to TCP (16 frames). Exported and imported the ZIP into a new browser page with clean storage. The full workspace snapshot matched after restoration.

| Test | Result |
|---|---|
| Communication → Signals → Dashboard → Communication | Passed; exact 1700000001 to 1700000003 UTC epoch range, with two cursors 2 s apart |
| Scoped capture model | Passed; counts 23 / 23 / 16 |
| Original captures, profiles, filter and clock models | Passed; roundtrip equality |
| Comment, bookmark, reference and selected frame | Passed |
| Non-default TRDP, transaction, anomaly and correlation settings | Passed; roundtrip equality |
| Invalid clock-model drift | Rejected |
| Unhandled JavaScript errors | None observed |

The 75-packet protocol smoke test and three Node.js unit scripts also passed. This does not certify real W2UI, Wasmoon, large-file handling, Windows file:// or all workspace failure modes. GitHub CI has not yet been executed remotely.

## Preview.5 Lua compatibility

Passed exact embedded shim tests with native Lua 5.4: telemetry, endian, bounds, masks, uint64 max, int64 min, nested calls, false preference default, expert and legacy registration. Mocked worker tests passed for packet context, field allowlist, lossless string and isolated error. All three prior Node scripts and both Chromium smoke tests passed. Real Wasmoon and real W2UI remain open; the telemetry fixture has not been run with Wasmoon.


## Preview.6 compiled Lua

- Node IR tests passed: existing telemetry values, modular decoder/cache, internal math/string, missing/cyclic/dynamic/path-like imports, blocked global, built-in mutation, bounds, exact uint64 field, persistent local writes, recursion limit and Lua truthiness.
- Chromium with W2UI test double: nine valid telemetry packets and one short packet; module UI, display filter, IR export, ZIP manifest module role, missing-module cleanup and re-enable; no Wasmoon requests or unhandled JS errors.
- Four prior Node tests and native Lua 5.4 shim passed; prior protocol browser and 62-packet workspace roundtrip passed.
- Isolated Node decoder microbenchmark, warm-up 10,000 calls, same 8-byte payload with five decoded fields and two columns, modular script: 10,000 calls in 63.6 ms and 100,000 calls in 558.2 ms. This excludes capture I/O, indexing, rendering, reassembly and comparison with Wasmoon. No full-app throughput claim.
- Real W2UI/Wasmoon, exhaustive Lua parity and security audit remain open.

## RC5 live UI regression
- Chromium with W2UI test double and real local WebSocket: staged PCAP and mixed-endian PCAPNG append, active filter and exact capture save passed (`tests/websocket-append.py`).
- Chromium with scrollable W2UI test double: stable Open/Apply opacity during live busy lock, connection LED, auto-scroll toggle, horizontal and vertical scroll preservation, one bulk refresh per chunk without pagination changes, and normal busy styling passed (`tests/websocket-live-controls.py`).
- Node core tests passed. Real W2UI CDN rendering and user-hardware performance not remeasured for RC5; RC4 decoding and bulk ingestion paths remain unchanged.

## RC7 — Plugin diagnostics

Settings → Plugins → Plugin diagnostics / debugging shows active and rejected Lua entries, dependencies, registered TCP/UDP ports, fields, matched/decoded/no-field/error/not-indexed counts, per-field emitted/indexed counts and up to five sample/error frame numbers. Refresh diagnostics recomputes from the current packet index; JSON export excludes raw payloads and decoded values. Recompile & re-decode retries all enabled plugins. Compiled IR isolates failing entries if the combined compilation fails; earlier accepted entries win conflicts. Wasmoon provides aggregate counters only. Counters are for packet-stage decoding, not reconstructed PDUs; no interactive Lua breakpoint debugger is included.

Verified: IR compiler tests, 6,895 native differential cases, Chromium with W2UI test double: modular demo, 10 matching packets, 9 indexed sequence/value fields, one short-packet expert field, report export, duplicate-plugin isolation, missing-module recovery and filtering. Full 380k packet wall-clock regression not rerun.

## RC8 — Numeric Lua for loops

Compiled IR now supports `for i = first, last [, step] do ... end`, nested loops and `break`. Safe integer bounds/steps only; zero step is a runtime error. Existing packet (4096) and load (100000) instruction budgets apply to each iteration, including empty loops. Fixed-layout decoders retain their native path; loop-bearing dissectors use the existing bounded IR. Generic `for ... in`, `while` and `repeat` are not supported. Repeated writes to the same field retain the last value (multi-value field indexing is not implemented here).

Example: import and enable `examples/plugins/samples-loop.lua`, then load `examples/plugins/samples-loop.pcap` (UDP 32001). Filter `samples.mean > 10` finds one packet; `samples.short` finds the intentionally truncated packet.

Local Node tests: `lua-for.mjs` (three compiler modes, signed steps, dynamic bounds, scopes, nesting, break, return, error and budget cases; sample PCAP), `lua-ir.mjs`, `lua-opt.mjs` (4649 comparisons), `lua-native.mjs` (6895 comparisons). Browser and full-size PCAP timing not re-measured for this change.

## RC9 — Computed Lua table keys

Passed local Node tests: lua-field-array (three compiler modes, dynamic numeric/string keys, persistent mutation rejection, table limit, duplicate fields and blocked globals), lua-for, lua-ir, lua-opt (4649 comparisons), lua-native (6895 comparisons), bulk-udp (30,000 records). No browser integration or full 200 MB timing test was rerun for RC9.

## RC14 — String library

PASS: `node tests/lua-string.mjs` (58 semantics, 18 errors/limits, 3 modes, demo PCAP); `lua-ir`, `lua-native` (6895 comparisons), `lua-opt` (4649 comparisons), `lua-for`, `lua-field-array`, `lua-ipairs`, `lua-while-repeat`, `lua-pairs-length`, `lua-table`, `bulk-udp` (30,000 records). PASS `python tests/lua-string-browser.py` (Chromium, W2UI test double, actual plugin import/activation, 3 PCAP records, 2 filters, no Wasmoon or page errors). Real W2UI and 380,000-record wall-clock performance not remeasured. No complete Lua 5.4 differential verification.
