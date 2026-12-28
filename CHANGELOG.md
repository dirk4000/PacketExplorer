## v0.13.1 — Pages demo and distribution cleanup

- Add a direct `dist/PacketExplorer-v0.13.1.html` download, byte-for-byte from the application source. The online single file uses the pinned W2UI CDN.
- Add an interactive GitHub Pages demo that fetches and loads the bundled synthetic topology capture. It demonstrates browser analysis; live network capture still requires a separate WSS source.
- Group coverage and qualification records under `docs/qualification/` and move Windows test launchers into `tests/`, with matching Bash launchers for Linux, macOS and WSL.

## v0.13.0 — Development preview (private release package)

- Version-only application transition from RC153; no decoding, reassembly, filtering or UI behavior changes.
- RC153 automated external review verified: 100 normal and 100 instrumented Chromium commands and six reference captures. Prepare the final release package and retain exact-build and manual publication gates.

## v0.13.0-rc.153 — Release preparation

- Repair the deterministic documentation graph generator for the current multi-line renderer and camera; verify exact directional counts and committed output in smoke and documentation CI. Refresh both SVG and PNG graphs from the original synthetic demo.
- Make the invisible label hit rectangle portable across SVG rasterizers using explicit fill-opacity=0. No packet model, filter or reassembly changes.
- Complete the MIT license notice with owner-confirmed copyright holder Dirk Heinrich; include project and Wasmoon/Lua notices in the staged Pages output. Update GitHub handoff, release notes and approval gates.

## v0.13.0-rc.152

- RC151 Windows reports: 35/37 quick Chromium commands passed; Mobile and RC113 failed. All six external reference captures passed with zero unresolved differences; the 45-second live soak passed (22,500 frames).
- Make topology arrow labels fully tappable with an explicit transparent hit rectangle and direct single-touch release selection. Suppress the subsequent synthetic click; dragging, pinch and cancellation must never select. Retain mouse and keyboard selection.
- Correct the RC113 browser assertion to match established completion-frame numbering without changing protocol logic. Verify the fresh snapshot object, identical full message identity, bytes, stable ID, order and invalidation on conflict.
- Focus the Windows retest script on both failed commands; retain the complete qualification and all previous tests.

## v0.13.0-rc.151

- Expand the logical Network topology layout with endpoint clearance, including crowded mobile portrait/landscape graphs, rather than squeezing all endpoints into the viewport. Keep existing nodes and edges, counts, graph limits and details.
- Two-finger pinch zoom around the gesture midpoint, single-finger drag to pan, mouse-wheel zoom, explicit zoom buttons and Fit. Initial mobile zoom keeps larger networks readable; Fit always reveals the full graph. Zoom and selection are independent; taps still select the target.
- Keep the camera through redraws, selection and viewport changes; export the complete logical graph as SVG, not only the current viewport. Reset camera on a new scope, search or graph limit.
- Add dense-layout geometry and actual gesture-handler regression, plus Chromium touch acceptance.

## v0.13.0-rc.150

- Network topology on mobile starts with details hidden; inspect selected endpoints or links using the Details icon without losing the selection. Desktop retains its open detail pane by default.
- Responsive portrait/landscape graph, compact tools and icon actions. Every displayed directed link now shows its exact packet count next to its arrowhead; reverse directions have separate labels. Label placement avoids endpoints and earlier labels where possible.
- Keep existing packet scopes, filtering, graph limits and CSV / SVG exports; SVG uses the current graph viewport. Add topology fixture checks and mobile/desktop browser acceptance.

## v0.13.0-rc.149

- Organize File menu into Capture files, Live capture and Export. Remove duplicate File > Import bundle; toolbar Open files already routes ZIP bundles, workspaces, plugin files and protocol definitions through their existing import and validation paths. Retain the contextual Plugins Settings import button.
- Rename direct capture operations to Open without preview / Append without preview. Keep existing replace/append semantics and Time Explorer/model-scope behavior. Direct capture loading only skips the metadata preview; ZIP confirmation and plugin validation are unchanged.
- Move Clear linked range from File to Signals. Label export formats explicitly (PCAPNG, CSV, plugin/definition ZIP, workspace ZIP).
- Extend actual load-dispatch/menu tests and browser acceptance for direct paths and workspace restore via the common Open picker.

## v0.13.0-rc.148

- Prevent the mobile on-screen keyboard from opening when selecting rows in read-only packet, Protocol Fields and analysis tables. W2UI 2.0 automatically focuses a hidden textarea; protect just that internal focus sink with readonly and inputmode=none on touch/narrow layouts, including recreated sinks. Keep focus and keyboard handlers intact; restore original desktop attributes. Editable Settings grids, filter and other real editors remain untouched.
- Add local regression for focus-sink protection, replacement, layout transition, original readonly attributes and cleanup, plus real-W2UI mobile row-tap and desktop checks.

## v0.13.0-rc.147

- Mobile focus mode: hide header, toolbar, filter, loaded files, pagination and status controls behind a narrow top reveal grip. Pull down at the top of the packet list to reveal; tap the grip or reverse gesture to hide. Request native fullscreen on explicit user action; retain focus mode if the browser refuses. Exit from the revealed header.
- Increase mobile splitter travel and touch target; retain a small packet-list minimum while allowing details to use most of the available height. Desktop splitter limits unchanged.
- Direct touch resize on resizable grid header edges (packet list, Protocol Fields, analysis and settings tables); packet list commits to current profile, other grid widths are session-local. Desktop mouse behavior is unchanged.
- In S7 Protocol Fields, display canonical data items in an indexed tree and render item return codes in hexadecimal with a meaning. Hide the redundant aggregate only when individual codes are present; preserve raw numeric values, filters, columns, copy and byte ranges.
- Extend regression tests for touch column interaction, splitter, focus fallback, S7 tree and numeric model, and browser acceptance.

## v0.13.0-rc.146

- Keep English document language and add standard `translate=no` and browser translation opt-out metadata to prevent unwanted automatic translation where supported.
- Compact mobile header: self-contained menu, files and details icons; visible active state, English accessible names, file count badge, no dependency on external icon fonts.
- Compact mobile Open, Go to frame, Help, Apply filter, and Browse filter fields buttons. Hide redundant filter label visually while retaining input accessibility; narrower named-filter selector. Desktop labels and menu entries remain unchanged.
- Extend local and Chromium mobile regression for translation metadata, icon visibility, dynamic file count, accessible labels and desktop behavior.

## v0.13.0-rc.145

- Hide the inline Messages checkbox in the mobile filter bar; no extra line is reserved for it. Keep the desktop shortcut and add the same persistent option in Settings > General > Packet list (Show virtual message rows).
- Virtual messages remain enabled by default; preserve previously saved explicit opt-outs. General Settings changes use the existing draft/save/cancel path and the same configuration field as the desktop shortcut.
- Extend the mobile browser regression and local settings/default tests to cover visibility, default, cancellation, save and desktop synchronization.

## v0.13.0-rc.144

- Assign virtual message IDs by completion-frame number rather than the traversal order of flows and TCP directions. Retain the decoder's intra-frame order. Remap all source-frame message IDs and reconstructed expert/comment projections together; live selection still uses immutable message identity.
- Emit S7 filter aliases once with the final scalar or aggregate value. Each canonical indexed item retains its own scalar value and exact byte range. No provisional aggregates in Protocol Fields (physical or virtual).
- Add exact regression assertions for the included S7 capture: former M10/frame 8 is now M6 with two individual return codes and a single aggregate; frame 9 retains its two PDU refs. Verify source references, plugin diagnostics, late fragmentation, live selection and OPC UA midstream chronology.

## v0.13.0-rc.143

- Generalize complete sequential TCP PDU decoding to S7/COTP, Modbus TCP, DNS TCP, MQTT, SOME/IP TCP and OPC UA with existing PDU length recognition. Preserve ordered field groups and byte ranges, isolated virtual contexts and partial-tail handling.
- Compact mobile workspace: loaded files hidden by default, collapse main toolbar after first successful capture, initially hide details and open on packet selection. Menu, Files and Details toggles remain accessible.
- Add touch horizontal timeline panning and visible zoomed-range sliders, preserving vertical scrolling and desktop mouse drag zoom.
- Keep raw TRDP version values; display major/minor and raw hexadecimal. Detect the newer tshark bytes field via catalog.
- Record narrowly verified Wireshark 4.6.3 differences separately from unresolved errors; independent wire validation remains mandatory. Preserve raw reference counts and recheck evidence during release review.
- Local qualification: 164 PASS. Exact-build Chromium and fresh independent tshark runs pending.

## v0.13.0-rc.142

- Decode all complete sequential TPKT/COTP/S7 PDUs in a physical TCP payload, preserving individual Protocol Fields groups and exact ranges. Index repeated values in packet scope; virtual PDU rows remain isolated.
- Compare ordered S7 header occurrences; independent raw-wire oracle verifies both PDUs in frame 9. Keep missing values, disagreement and incomplete rows as failures.
- Archive six-capture reference results automatically, with raw wire evidence for disagreements.

## v0.13.0-rc.141

- Recognize two exact known tshark Lua startup diagnostics before frame rows; preserve diagnostics and reject unexpected rows.
- Add positive and negative regression cases. No decoder or reference value changes.
- TRDP, OPC UA and S7comm reference differences remain unresolved.

## v0.13.0-rc.140

- Exclude generated test results from suite identity; retain source and fixture hashing.
- Record reference mismatch values and invalid frame rows without relaxing gates.
- Pending fresh browser and tshark evidence; not authorized for publication.

# RC139 – final qualification handoff

- One Windows command collects complete normal regression, separate Chromium coverage and installed tshark comparison into a single local ZIP. Coverage is skipped if normal regression fails.
- Verify exact build and suite hashes, complete command inventories, distinct logs, recompute coverage from exact-source snapshots and reconcile independent reference counts. Reject incomplete or stale evidence.
- No production behavior changes; publication is never automatic.

# RC138 – Lua budget browser test and measured coverage

- Open collapsed runtime settings before clicking CDN; require self-test state and active worker, preserve the offline error test.
- Verify deliberate rejection of fake local assets, then upload authentic embedded JS/WASM bytes and require PASS, active worker, and preserved IR budget after returning.
- Actual Wasmoon Node VM adapter now also exercises local source, invalid assets, retry and cleanup. No production decoder/interpreter changes.

# RC137 – RC136 full Chromium regression correction

- Restore saved physical frame only after clearing the workspace busy state; report invalid saved selection instead of silent success.
- Update mock click selection semantics, DNS exact IDs, explicit Wasmoon CDN failure, ordinary busy styling and JS metadata parity checks.
- Execute workspace restore and DNS publish path in new Node regressions; real W2UI byte-highlighting test expanded for reconstructed MEDIA.
- Full browser suite mandatory for qualification. No new features.

# RC136 – Fault injection, stress and measured regression

- 20 storage/export failure scenarios with in-memory OPFS double, including index corruption, cancel, quota/close and exact content fingerprint across multiple chunks.
- 1,277 capture prefixes for each reader path; 48 malformed complete records/blocks rejected.
- 28 invalid filter/config cases and 300 repeated live filter submissions; preserved last-valid committed filter and invalid draft.
- 96 TCP segment permutations, sequence wrap, gap, duplicate/conflict and direction isolation.
- 120,000-frame accelerated stress and separate one-million-frame run, bounded raw caches, byte-exact snapshots.
- New timed real-W2UI WebSocket soak, default 45 s, optional up to 30 min. No feature changes.

# RC135 – measured coverage and independent wire validation

- Opt-in genuine V8 precise coverage of all Node regression commands; AST statement/function entry and explicit branch-arm metrics, whole source denominator and per-function gap inventory.
- Optional Chromium main-page coverage and local tshark reference runner.
- Full shipped-capture independent raw-wire oracle. No application behavior changes.

# RC134 – Expanded QA (no analysis feature changes)

- All bundled captures: 14 independent native-field/raw-byte predicates on each frame, cold and warm production bitmap cache; stale generations rejected.
- 256 synthetic two-PDU/four-SDU arrangements and four visibility settings; exact row identity, including negative sibling correlation.
- Multi-file sparse PCAPNG export, original bytes and exact timestamp ticks, resolution, offset and Unicode comments, cancelled export.
- Real W2UI append, filter identities, navigation, annotation, displayed/all export and reimport acceptance; add four existing workflow tests to the default browser suite.

## RC133 — Qualification coverage

No feature, decoder, filter or row-creation changes. Frozen capture inventory, native physical selection and actual production detail-model regressions across all shipped examples and test fixtures, eight display-setting combinations, caught detail-exception diagnostics and deliberate fault injection. Additional mandatory actual-W2UI corpus browser gate. Qualification rejects missing or incomplete coverage evidence.

## RC132 — Native TRDP Protocol Fields selection

Reproduced against the unmodified bundled TRDP Analysis Demo. The packet selection code passed entry pairs to a routine expecting field objects, causing an exception in the detail pane. Normalize reference entries once and reuse the exact same field objects for display and byte-range projection. No filter, decoder or packet-row changes.

## RC131 — Protocol context on SDU rows

Virtual SDU selection retains filter-consistent parent protocol fields (including native TRDP), exact available byte ranges and the selected SDU. Sibling-owned fields are excluded. Both physical-backed SDUs and reconstructed message SDUs are covered; initial and error detail states remain scoped. Filtering, row creation and decoder behavior are unchanged.

# v0.13.0 — Development preview (staged)

First planned public preview, based on RC130. Application changes relative to RC130 are limited to the version identifier; no decoder, filter, runtime or UI feature changes. MIT selected. Publication is not yet approved. See the release notes and checklist.

## RC130 — Freeze candidate and Chromium regression correction

- RC128 external Windows Chromium report: 28/29 passed. The sole failed test expected an obsolete Wasmoon rejection for standard `dissect_tcp_pdus`, supported since RC87.
- Isolate the Compiled IR Lua cache browser gate from the obsolete engine-switch expectation; preserve its five-PDU decode, cache replay parity, shared memory budget and reassembly toggle assertions. Actual Wasmoon switching and native TCP reassembly continue to have a separate quick-suite gate.
- No decoder, filter, cache algorithm or interpreter change. Freeze feature scope for review; no public release authorization.

## RC129 — Release qualification and reproducible packaging

- No new analysis features. Added a 51-pass, 256-message actual Lua IR replay regression, covering bounded scan admission, exact six-way replay budget, cache release and stale asynchronous Wasmoon result invalidation.
- Added `tools/qualify_release.py`, which executes workflow Node tests, Python/module syntax, real native Lua tests, integrity checks and Pages review build/link validation without installing anything. Browser results are validated separately against the exact application and test-suite SHA-256 identity. Missing, failed, stale, interrupted or partial reports cannot pass the required-browser gate.
- Added deterministic internal review ZIP packaging with `MANIFEST.sha256`, complete per-file integrity verification and exclusion of transient local reports. Checksums are integrity checks, not signatures or proof of authenticity.
- Corrected three missing historical report files in the static documentation review build. Browser runner now records test-suite identity and distinguishes quick, full and focused runs.

## RC128 — Lua result replay and plugin diagnostics

- New local Settings → Plugins → Lua runtime option **Cache Lua results (stateless)**, disabled by default. No Lua source changes or migration to JavaScript are necessary. Enable only if the active Lua decoders do not rely on previous calls. This caches successful final reassembled message results, not the interpreter, probes, or source code.
- Compiled IR: exact input bytes and exposed metadata for TCP PDUs with compatible framing, UDP application messages and reconstructed IP datagrams. Wasmoon: successful final reconstructed UDP/IP datagram RPC results. Native TCP desegment callbacks, packet-level decoding, profiling/logging and non-live reanalysis remain uncached. Both caches preserve values, detail output, comments and Expert Info. Errors/empty results are not admitted; output copied on admission and replay.
- Optional Lua cache joins the configured total replay budget as a sixth partition; inactive Lua caching leaves the original five partitions unchanged. Clear on plugin/engine reload, capture close/replacement, manual cache release and static reanalysis. Scan-resistant capacity protection retained.
- Diagnostic export version 2 separates explicit rejection from runtime error (including Decode As), reports overlapping decoder engines/ports, source-located implicit-global warnings and Lua replay counters. Fatally rejected registration and ordinary packet rejection remain distinct.

## RC127 — Exact virtual-row filtering and navigation

- Evaluate `tcp.reassembled.data` and `ip.reassembled.data` against the individual reconstructed message when displaying virtual rows. Store exact matching message IDs separately from the physical-frame bitmap; do not reuse a warm frame-only bitmap as a row result. Normal transport/frame raw fields continue to refer to source-frame bytes. OPC UA Variant-byte matching remains SDU-local.
- Prevent missing application fields on a virtual row from falling back to aggregated sibling PDU/reassembled aliases on its source frame. Keep normal transport metadata readable.
- Apply raw-payload predicates to ordinary message-row rendering as well as explicitly typed filters. Negation and combined predicates are evaluated at the correct row level.
- Navigate to a physical frame in temporary unfiltered context if its source frame is present but the physical row itself is hidden (e.g. `frame.virtual`). Restore the original exact selected PDU/SDU and unchanged display filter when returning. Dashboard jumps use the same path.
- Keep an exact SDU selection (including physical-plugin SDUs) across refresh when visible; clear removed selections instead of silently showing an inaccessible parent. Guard same-frame async SDU detail requests against stale results.

## RC126 — Resource budgets and capture lifecycle

- Configurable shared estimated replay-cache budget (10/20/40 MiB, five equal partitions); existing 40 MiB default preserved. Performance Lab reports replay, raw-reader, column, SDU, bitmap/posting and live-receive statistics independently; optional browser heap sample is not a process-memory total.
- Release analysis caches without deleting loaded captures, decoded fields or live archive. Changing the budget or releasing caches is blocked during live reception or active analysis.
- Reset capture-owned UI references and cancel stale stream/basic-protocol requests on replacement/close; correct bitmap accounting for repeated keys.
- Fix RC125 Chromium regression fixture: late DNS response verifies native incremental correlation without relying on unverified midstream OPC UA transaction admission. Existing TCP replay and overlap checks retained.

## RC125 — Scan-resistant live replay and soak validation

- Prevent repeated full live scans from cyclically evicting their own cache entries when captures exceed cache capacity. TCP wire/native PDU, IP datagram, OPC UA service and opted-in JavaScript result caches retain admitted entries during a full live pass; new entries are admitted only when space is available. Unused entries are retired after a successful pass, not after an interrupted pass. Ordinary non-scan cache use retains LRU behavior.
- Exact invalidation, byte limits, output copies, and normal decoding on a cache miss remain unchanged. Added scanSkipped/scanRetired diagnostics. Admission state uses one bounded marker per admitted entry instead of an unbounded history.
- Added deterministic oversized-cache stress and 1,000 continuous receive/commit cycle tests; extended production TCP/JS replay and Chromium WebSocket capacity gate.

## RC124 — Explicit stateless JavaScript decoder replay

- JavaScript registrations may opt in with `stateless: true`. Only successful final decoding of reconstructed TCP PDUs (declared length/fixed/custom framing), UDP application messages and IP datagrams during live reanalysis is eligible.
- Exact visible bytes and all exposed per-message metadata (stage, frame, timestamp, addresses and ports) are checked. The hash is only a candidate index; collisions are verified byte for byte.
- Fields, repeated values, SDU scope records, generated comments, Expert Info and column output replay independently of later mutation. Plugins without opt-in, Lua/Wasmoon, native desegment callbacks, physical packets, probes, selected-detail/debug and active profiling/logging remain uncached.
- Fresh plugin activation, static reanalysis and capture replacement/close clear state. Estimated shared per-project LRU budget: 8 MiB / 2,048 entries, with 64 KiB input and 256 KiB output admission limits.
- Diagnostics mark opt-in routes and expose `jsReplayCache` counters.

## RC123 — Incremental live transaction matching

- Reuse exact native transaction event prefixes per capture/transport flow and correlate append-only suffixes. Changed or removed earlier events invalidate only their flow.
- Timeouts are evaluated against the current capture end; timed-out requests remain eligible for late responses. Pending FIFO and ambiguous-key behavior match the existing full matcher.
- Rebuild TRDP MD multicast associations across flows every pass, including duplicate responders and unicast ambiguity. Custom transaction rules and static capture analysis use the full matcher.
- Rebind every result to current logical messages and rebuild transaction IDs, packet fields, TLS session summaries and downstream anomaly projections.
- Bounded estimated 8 MiB / 2048-flow state; new transactionWork diagnostics.

## RC122 — Native TCP PDU replay

- Reuse native framing and decoded wire-PDU fields for unchanged live TCP directions (OPC UA, DNS, Modbus, S7comm, MQTT, SOME/IP, TLS records).
- Exact packet-signature, capture identity, ports and Decode As routing gate each reuse. Changed directions and conflicting overlaps are reconstructed; all session/channel state, transaction correlation, SDU projection and plugin execution remain fresh.
- Shared 8 MiB estimated LRU budget with wire replay; native entries capped at 1 MiB and copied on read/write. HTTP/HTTP2 and custom framing remain on the existing path.
- Added diagnostics nativeHits, nativeMisses, nativeEntries, nativeBytes and a seven-protocol regression gate.

## RC121 — Native OPC UA service replay

- During live analysis, memoize complete pure UA Binary decoding for Read/Write/Browse/BrowseNext/Publish requests and responses, keyed by exact service body bytes. Hash lookup is only an accelerator; byte comparison prevents collision hits. Changed data, partial decode, oversized bodies and other services use the decoder normally.
- Cache stores private copies of raw bodies and their decoded plain-object results, and restores independent copies. Estimated 8 MiB / 1024 entries, up to 128 KiB per body; clear when capture state is replaced or closed. Session activation and other non-allowlisted services are bypassed.
- Keep security-policy decisions, chunk/sequence handling, request IDs, frame references, source spans, message publication, transactions and Lua/JS/native extra dissectors outside the cache. Static captures retain existing decode path.
- Add analysis.uaServiceReplayCache diagnostics and real PCAP parity, policy gate, changed values, mutation, collision, bounds and production live reuse tests. Existing browser TCP replay gate also verifies service-cache reuse.

## RC120 — Incremental live transport index

- Reuse the physical transport index and its projected stream ID columns for explicitly append-only live analysis when no IP fragment groups exist. Only new physical frames are added; stream IDs, capture/interface/VLAN identity, TCP SYN incarnations and UDP grouping retain their full-rebuild semantics.
- Invalidate on reset, replacement, settings/plugin rebuild, mismatching packet/store identity, or any IP fragment group. Failed builds do not commit a new checkpoint. Deferred live imports catch up from the last successful index.
- Other unified application, transaction and anomaly analysis is still rebuilt. RC118 TCP raw replay and RC119 field isolation retained. New diagnostics: analysis.transportWork (mode, reusedFrames, scannedFrames, addedTransport).
- Production live append and mixed 100,000-frame parity test added; browser TCP replay gate extended with exact transport work counts.

## RC119 — OPC UA wire-PDU field isolation and browser oracle

- External RC116 Chromium report matches exact HTML SHA-256; 25/26 browser cases and 4/4 setup gates passed, no timeouts. Failure in the row-type test was an incomplete expected set, not proof of extra decoded SDUs: 4 wire TCP PDUs + 4 decoded OPC UA service PDUs + 7 SDUs = 15 virtual rows.
- Correct the browser test to cover both PDU tiers, retain RC117 visibility settings and exercise strict NodeID/Value/byte filters and toolbar toggling.
- Fix an independently reproduced application field leak: an OPC UA TCP wire PDU or unrelated virtual row must not inherit missing OPC UA service aliases from its physical completion frame. Only an OPC UA service message owns decoded Variant byte ranges. Apply the same rule to the normal display filter and explicit virtual filters.
- Expand the Node regression using the actual reported PCAP, including exact expected row sets, wire-chunk fields, sibling service aliases, raw Variant bytes and production legacy rendering. Preserve RC118 live TCP cache.

## RC118 — Live TCP direction replay cache

- Reuse strict, immutable raw TCP stream parts for unchanged physical TCP directions during live unified analysis. Exact per-direction packet sequence/flags/offset signature and capture/reader/append identity are checked. Direction changes (including duplicate, out-of-order and conflicting segments) trigger recomputation.
- Use bounded cache (8 MiB estimated, 2,048 directions, maximum 512 KiB payload and 4,096 packet metadata entries per direction); each caller gets private raw byte copies. No retention of old live File snapshots. Reconstructed IP directions bypass this cache. Clear on capture replace/close/renumber.
- Integrate both worker-prefetch and main-thread HTTP/fallback paths; native/application/plugin decode and field projections still rerun. Add diagnostics `analysis.tcpReplayCache` and worker `replayHits`.
- RC117 row filters unchanged. New regression compares worker and main PDU bytes, fields, source spans and notes, overlap invalidation, bounds, and late append; real WebSocket/W2UI gate prepared.

## RC117 — Respect virtual row visibility

- Fix RC116 regression: explicit virtual/type conditions no longer enable hidden PDU or SDU rows. This addresses extra parent PDU hits when individual SDUs are displayed.
- PDU and SDU visibility settings independently gate candidate generation. PDU toolbar toggles reapply the committed row filter.
- Extend the row-type regression with all visibility combinations, same-node/value correlation, intersection with the ordinary filter in SDU-only mode and the browser toolbar toggle. Retain the RC115 performance work.

## RC116 — Explicit display row filters

- Add `frame.virtual` and `frame.type` (physical/pdu/sdu) in the display filter and column catalog.
- Evaluate the complete filter independently for each matching row, including proper SDU correlation; do not allow contributing physical frames or sibling messages to leak into virtual-only results.
- Honor Boolean operators, named/profile filters and existing raw-byte semantics; matching virtual rows override default visibility only during explicit row-type filtering. Keep legacy rendering when no row-type condition is active.
- Retain RC115 live performance changes and RC114 browser fixes (RC114 externally confirmed by user).
- Add Node fixture regression and a Chromium/W2UI test to the external test runner.

## RC115 — Live reassembly performance

- IP live append now replays only incoming fragments and the last group still active at the previous capture EOF for an arriving key; preserves completed groups, file/interface/VLAN identity, timeout, reuse, and conflicting/overlapping-but-still-active groups. Overlapping append cursor falls back to full analysis. Exact parity against full replay, including every prefix of the RC111 real IPv4/IPv6 capture.
- Bounded reconstructed IP wire-byte cache (8 MiB estimated budget and at most 16,384 entries); copies on insertion/retrieval, always freshly decodes, capture/reader identity checks, reset epoch prevents stale in-flight read repopulation. No retained decoder or plugin state.
- Avoid reads/allocations for empty physical TCP payloads, and skip sequence sorting when capture order already matches sequence and frame ID order. Keep SYN/sequence/gap/conflict semantics.
- Add work counters, byte-cache diagnostics, synthetic A/B benchmarks and actual WebSocket/W2UI performance gate. RC114 browser fixes retained unchanged; external RC114/RC115 retest remains outstanding.
- All existing analysis/protocol features retained. No full per-flow incremental TCP/application indexing yet.

## RC114 — RC113 external browser feedback

- External Windows Chromium report matched exact RC113 HTML hash: 23/25 tests and 4/4 setup passed, including live WebSocket reassembly, SDU filtering and detail scroll-anchor tests. No timeouts or skipped tests.
- Fix overly strict IPv6 assertion in the combined-layer browser test. The 8-byte destination-options extension header shifts the 91-byte OPC UA body wholly into the final fragment; assert the exact per-version physical source spans instead. Node wire-oracle checks confirm the two IPv4 spans and one IPv6 span. No change to reassembly logic.
- Follow Stream explicitly establishes the filter input as the modal focus-return target, and the Filter packets button explicitly focuses it after closing. The RC113 failure was immediately after attempted input fill, before calling setReference. Focus-race diagnosis remains to be verified in actual Chromium; improved browser diagnostics retain the actual user-input assertion.
- Chromium runner gets build, report title and report directory label from HTML build metadata, avoiding stale RC110 report labels.
- Defer planned performance work until targeted browser acceptance passes.

## RC113

- Preserve an unambiguous selected message on live reanalysis even if reconstructed message IDs change; compare immutable physical contributor frames, kind, protocol, length, direction, request and body bytes (or indexed range). Clear selection if it has vanished or is ambiguous; never bind to a reused numeric message ID.
- Live pending status explicitly distinguishes the retained analyzed snapshot from newly appended packets.
- New deterministic 11-frame live PCAP: first valid OPC UA message, deferred/missing middle fragment with later TCP data, late completion, identical retransmission and contradictory retransmission. Actual production append, IP and unified index functions tested across snapshots, including removal of stale PDU/SDU fields and same-SDU filter results.
- New 19-frame PCAPNG: two interfaces with identical VLAN/IP/port tuples and fragment IDs, plus incomplete groups split across interfaces. Also verify unrelated files do not join a conflicted TCP stream.
- Real WebSocket + W2UI browser scenario added to standard runner and browser workflow; external Chromium verification pending. Full Node regression passes.

## RC112

- Preserve VLAN identity when a reconstructed IP datagram enters the unified TCP/UDP transport index, so tagged fragmented and non-fragmented segments share the correct stream.
- Resolve TCP PDU and plaintext OPC UA message byte spans through complete IPv4/IPv6 fragment groups back to physical frame offsets. Identical IPv4 overlap uses the same first-observed byte policy as reconstruction. Show physical source spans in Unified Reassembly and Follow PDU details; retain original fragment dependency frame list.
- Preserve logical TCP port context on TCP PDU and application message rows completed on an IP fragment without a TCP header. SDU-correlated filters can combine TCP port, NodeId, Value and raw Variant bytes without inventing fields in the physical capture.
- Two deterministic mixed-layer PCAPs (18 frames total), including IPv6 fragmentable extension headers, out-of-order fragments, identical IPv4 overlap and incomplete negative groups. Verify eight PDUs and eight OPC UA messages, source bytes, exact SDU filtering and reindex parity.
- Add an asset-aware Chromium test to the standard runner and browser workflow. Real Chromium validation remains pending.

## RC111

- RC110 targeted test reported successful by the user.
- Normal Follow TCP Stream now checks contradictory overlaps like unified reassembly. Conflicting bytes are explicitly labelled in raw preview/export; all synchronous and asynchronous PDU entry points reject known conflicts.
- Preserve exact PDU byte-to-TCP-payload spans across partial retransmissions and PDU boundaries for standard, fixed/length-framed and native desegment routes. Follow PDU details expose these spans where the contributor is a physical TCP packet (no fabricated IP-fragment provenance).
- Add a deterministic 36-frame PCAP and manifest covering TCP sequence wraparound, out-of-order data, identical/partial retransmissions, coalesced PDUs, loss and conflicts; IPv4/IPv6 complete/incomplete, overlap policy, invalid alignment and atomic IPv6.
- Extend independent wire validation to 22 fixtures. Existing segmented OPC UA and nested SDU regression tests retained. Browser acceptance pending.

## RC110

- RC109 external reports exact build hash matched. SDU Lua/JS + OPC UA retests 2/2 pass; separate real W2UI 100k/300k SDU benchmark passes. Full standard suite 22/23, one intermittent detail-scroll assertion failed.
- Prevent W2UI delayed focus/selection from disclosure-control mousedown; disable competing native scroll anchoring in the detail grid and synchronize W2UI's virtual-scroll state after restoration.
- Strengthen focused browser diagnostics: check initial scroll position, immediate and settled anchor position, report before/after positions and focus. Local actual Chromium unavailable; correction needs external verification.
- No new reassembly features. Continue quality-first roadmap.

## RC109

- Fix explicit SDU Lua IR plugin flat/legacy field index: preserve all repeated values rather than last occurrence. The SDU-aware evaluator still tests same-scope conditions.
- Literal module dependencies inherit the opt-in; unmarked Lua plugins keep the historical last-write-wins/native-layout behavior.
- RC108 Windows Chromium report verified against the exact HTML hash: 22/23 browser tests and 4/4 setup. The only failed assertion was legacy-mode results for the SDU plugin test. The IR defect reproduces in RC107 and RC108. Browser test now reports engine prefix and actual flat fields on failure.
- RC109 browser rerun and optional RC108 large SDU performance test remain pending.

## RC108

- Compact versioned SDU index: field names, namespace and ownership stored once per PDU; exact byte ranges preserved and expanded only for detail.
- Bounded content-keyed plugin and bounded OPC UA derived-scope caches (8 MiB estimated weight each); reconstructed messages retain compact strings instead of expanded scope objects.
- Filter evaluation on compact SDUs without constructing per-SDU field maps or proxies. Exact, pure indexed SDU queries reuse existing bounded result-bitmap infrastructure; mixed/virtual/raw predicates remain full evaluations.
- Linear partition of nested OPC UA raw Variant value ranges by structured-array owner.
- Performance diagnostics include SDU cache limits/hits/misses/evictions. Added deterministic PCAP generator, JavaScript sample, Node A/B benchmarks and optional real-W2UI Chromium load benchmark.
- RC107 external Chromium tests reported green by the user.

## RC107

- Nested structured OPC UA SDUs, including monitored items within PublishResponse notifications.
- Opt-in JavaScript SDU trees (`sdus: true` / `addSDU`) and explicit Lua `SDU:` tree markers, with ancestor fields and sibling isolation.
- SDU virtual rows for physical plugin packets and reconstructed messages, separate byte ranges and preserved flat/legacy mode.
- Example plugins and four-frame synthetic capture; normal non-SDU queries retain existing index/bitmap/live-append paths.
- RC106 clipboard retest reported successful by the user.

## RC106

- Explicitly focus the packet-details grid after row selection. Handle Ctrl/Cmd+C in scoped document capture before the W2UI hidden input, including a brief body-focus transition after clicking the grid; unrelated input fields retain native copy.
- Retain the full W2UI model values and renderer-only shortening. Clipboard paths continue using model-based full serialization.
- Improve Chromium copy test diagnostics (focus target, selection and actual copied text); test button as well as keyboard and unrelated filter input.
- RC105 external acceptance: 21/22 Chromium tests passed, including SDUs and reference draft. RC106 real-browser clipboard retest pending.

## RC105

- OPC UA same-SDU display filters (default on), optional virtual SDU rows in Settings → General. Decode-based correlation, separate row IDs, scoped field values and reconstructed byte selection. Legacy packet-wide matching is configurable.
- Preserve the uncommitted filter draft when changing or clearing the time reference, without replacing subsequent user edits.
- Correct the real W2UI regression test to use Ctrl+C rather than calling copy() without a keyboard event; test exact 1000-element and 1000-byte text.
- Add a segmented OPC UA fixture including sibling WriteValues and two application messages in a single frame, core and Chromium tests.
- Scope limited to complete OPC UA messages with top-level structured service-array entries. Independent nested-array and arbitrary plugin SDU support remains future work.

## RC104

- Lua Compiled IR accepts implicit globals (assignments without `local`) within functions, loops and branches, including multi-assignment and helper functions. File globals and lexical locals have distinct scopes. Missing local is a line-addressable Warning in Source / Output, not a syntax or registration error.
- Packet-time assignments use per-file scratch overlays, reset in every decode/probe/framing call, including on exceptions. Initial load-time globals remain unchanged; reassignments within one packet work. Mutable persistent tables/captured locals, host APIs and identifiers with no known declaration or assignment remain protected. Use Wasmoon for actual persistent Lua state.
- Debug Watch shows Packet global / File global. Existing Wasmoon execution semantics unchanged; the editor reports warnings on Lua sources the IR parser understands. Lua-to-JS migration remains conservative about unsupported globals.
- Deterministic Lua compatibility tests and browser editor warning test added.

## RC103

- Corrected Protocol Fields data model: W2UI records retain original typed values and plain keys / layer labels. Only column render callbacks produce escaped, shortened previews, indentation and disclosure arrows. Built-in grid Copy and keyboard Ctrl/Cmd+C, native clipboard event, context menu and toolbar Copy export the full original hierarchy, never preview text. Uint8Array / DataView / ArrayBuffer copy as complete colon-separated hex, numeric arrays as complete lists.
- OPC UA details include complete non-secret ByteString values using verified decoded byte spans, without expanding the indexed field catalog or changing security settings. Variant-specific filters remain scoped.
- RC102 external report: 17/21 passed. Fixed Settings close/reopen race (affects security and plugin editor), narrowed Lua Watch test's heading selector, switched detail scroll test to the W2UI scrolling API while retaining anchor assertions. Browser retest required.
- New regression checks exact original values and renderer separation, complete binary and multi-selection copy, and stale close event behavior. Browser tests verify native W2UI copy and Ctrl+C on 1000-element data.

## RC102

- Plugin Source opens a maximizable editor for Lua, JavaScript and TRDP XML, with numbered lines, current line/column, Go to line, explicit syntax check, Apply, Ctrl+S/Ctrl+G and a diagnostics output table. Double-click or Enter navigates to a reported source location, including installed module files. Source changes retain the plugin ID and enable state unless explicitly changed.
- Settings → Security: independent persistent **Yes / No / Ask** policies for direct JavaScript and Wasmoon. Ask is the default. No blocks activation and deactivates the affected active plugins; Wasmoon No returns the engine to Compiled IR. Policies are browser-local, not imported from settings or workspaces. Explicit trust for manually supplied Wasmoon runtime assets remains required.
- JavaScript syntax checking does not execute plugin source. Compiled Lua uses its parser; Wasmoon runtime validation occurs on enabled Apply. Diagnostics without reliable locations do not invent line numbers.
- Added deterministic checks and focused Chromium UI test. Local real Chromium unavailable; external UI acceptance pending.

## RC101

- Preserve real TCP provenance through OPC UA framing and multi-chunk message assembly; physical protocol fields mark the exact intersection with the selected frame, including continuation frames. Reassembled messages retain complete ranges. IP-fragment synthetic offsets are not substituted for physical offsets.
- Full ByteString display/clipboard value decoded from original bytes (no 512-byte preview truncation in clipboard), and long arrays/strings display a bounded beginning plus ellipsis. Copy still uses the full value.
- New field-scoped byte filters: `opcua.value contains 04:00:00` and `opcua.value.bytes contains 04:00:00`; explicit `opcua.value.bytes matches "04:00:00:[0-9a-f]{2}"`. Only decoded Variant value ranges are searched, not unrelated header fields or outer length/mask bytes. Legacy decoded scalar/text expressions unchanged.
- Detail expand/collapse retains the visible anchor and scroll position, even during regex search. New deterministic app tests and augmented Chromium checks.

## RC100 retest kit (application unchanged)

- External Chromium: 19/20 passed. Mobile dialog layouts now pass.
- Correct the mobile test targeting the first non-layer row instead of the exact selected field; explicitly verify both Lua parent and uint16 field byte ranges through viewport changes. The correction does not change application behavior or version.

## RC100

- OPC UA: separate services in one captured TCP frame, individual structured Read/Write items and nested value arrays; canonical indexed names unchanged, verified encoded ranges. Single-chunk reconstructed TCP PDU view includes service details only when matched to an accepted plaintext message.
- Protocol Fields filter: matching subtrees open initially and can be collapsed/reopened without clearing the search. Normal expansion state is preserved separately.
- Raw captured bytes: `frame.bytes contains 04:00:00:02` (also `4:0:0:02`), `frame.bytes matches "04:00:00:[0-9a-f]{2}"`, plus byte slices and length. Regex matches normalized colon-separated hex, not decoded text. Existing `frame` and payload regex semantics are unchanged.
- New synthetic multi-service PCAP and controller regression; extended real-browser test cases pending external Chromium execution.

## RC99

- RC98 external Windows Chromium retest: 8/9 passed, including all real W2UI detail controls, Lua debugger, Wasmoon TCP, reconstructed events and JS tree. One remaining mobile settings width failure.
- Bound plugin runtime select/label widths to the card, allow wrapping, stack runtime controls on narrow screens, keep plugin action lists and storage controls within their container. No horizontal overflow clipping.
- Mobile browser test now covers General/advanced runtime, Status and Debug and reports offending elements with viewport and width diagnostics; focused mobile launcher provided. Actual RC99 browser confirmation pending.

## RC98

- Correct TCP desegmentation probe metadata for column-backed packet references; explicit source/destination ports and addresses. Reject missing/invalid probe replies rather than silently accepting segment-sized PDUs.
- Reconstructed expert/comment and media integration now use the same column-backed packet metadata as the production browser.
- Windows Chromium tests: explicit UTF-8 reads and process mode; correct selectors for real W2UI data cells; JS tree tests follow the current layer naming and explicit expansion control.
- Targeted retest launcher covers eight external RC96 failures and the new RC97 detail UI test. External revalidation remains pending.

## RC97

- Resizable protocol/byte panes (desktop), native W2UI multi-selection, recursive subtree copy and union byte highlighting.
- Collapsible large OPC UA primitive Variant arrays and structured TRDP arrays; exact encoded spans retained; additional OPC UA detail values do not extend indexed filters.
- Case-insensitive regex toggle in Protocol fields; invalid expressions are reported. Added deterministic and real-browser interaction tests. Actual browser confirmation pending.

## RC96
- Fix stale Wasmoon activation gate left behind when RC87 added standard native TCP desegmentation and dissect_tcp_pdus. Standard TCP plugins now reach the actual runtime; custom PacketExplorer framing/fragment callbacks still require Compiled IR. Check enabled modules as well as entry files.
- Keep selected Lua engine and budget consistent when live reception, a deferred live backlog or an active operation prevents decoder changes; guard runtime asset changes, reload, and bundle import before mutating decoder state.
- Require explicit trust confirmation for newly enabled Wasmoon Lua plugins and edited Wasmoon source. Enforce existing source limits when restoring local plugins; display a diagnostic on failure. Share the reserved-field validator between IR and Wasmoon, including the JavaScript namespace.
- Validate the real bundled Wasmoon runtime, production activation controller, debugger, native TCP, comments/Expert Info, project modules and engine-specific limitations; repeat all Node workflow invocations. Genuine browser/real-capture release acceptance remains open.

## RC95
- Fast numeric bitmap leaf evaluation using contiguous typed scalar columns; conservative fallback preserves filter semantics, canonical aliases, sparse exceptions, cancellation and cache behavior.
- Add explicit filter interaction telemetry: queue time, grid return and second foreground animation-frame opportunity; refresh measurements in Performance Lab.
- Add production differential tests and reproducible seven-pair cold bitmap benchmark over 100k, 380k and 1M synthetic records. Real W2UI paint and multi-hour live validation remain pending.

## RC94
- Fix OPC UA transport-header inconsistency: physical packet and reassembly paths share the same type/chunk/minimum-size and 32 MiB bounds. Invalid short HEL/ACK/OPN/MSG/CLO/ERR/RHE no longer register as decoded OPC UA.
- Add independent wire-value and span validation for selected Ethernet/IPv4/TCP/UDP, TRDP PD, OPC UA and S7 headers; 20 bundled captures, 430 frames, 2,704 pairs and 13,661 selected prefix decodes.
- Add local bounded tshark differential CLI with fixed allowlisted field mappings, raw sequence numbers, reference coverage/mismatch counts, no raw payload export, and manual reference CI review workflow.
- Actual tshark comparison on authorized real captures remains pending.

## RC93
- Second professional UI pass: persistent dialog headers, flex-scroll analysis bodies, clearly separated result, detail and chart sections in Transactions, Unified Reassembly, TRDP and Industrial Timing. Expert findings use an independent scrollable table.
- Desktop chart/detail columns stack for narrow windows; transaction plot uses available canvas width. Selection-dependent Copy buttons for transaction, reassembly, TRDP and TCP direction details use existing clipboard fallback and selection guards.
- Keep existing analysis action IDs and grid controllers; protocol decoding, filter semantics and live paths are unchanged. Add real-W2UI desktop/mobile dialog test and screenshot candidates (pending execution).
- RC93 is an extension of UI hardening; external reference-capture protocol acceptance remains open.

## RC92
- First professional UI pass: compact brand and command bars, grouped Analyze actions (all 18 preserved), clearer filter and empty state, restrained consistent control / panel / dialog appearance.
- Keyboard and pointer resizing share one clamped routine; visible focus, Home/End and Shift+Arrow support; clearer filter accessible label.
- Existing W2UI grids and decode/filter/live behavior retained. Real browser visual and responsive acceptance pending.
- Updated release roadmap gives UI an explicit milestone before further protocol validation.

## RC91
- Illustrated, responsive GitHub Pages project introduction with explicit portability, industrial Ethernet and performance focus.
- Preserve the full previous README as USER-GUIDE.md; add quick-start, release scope, performance evidence and documentation navigation.
- Reproducible production-rendered topology figures and synthetic 440-packet PCAP fixture; all-traffic and TRDP-only views.
- Static Pages build and local-link verification, review-only CI artifact and genuine W2UI screenshot capture workflow (pending execution).
- No analyzer behavior change beyond the build version; no public deployment or legacy Windows compatibility claim.

## RC90
- Live append update intervals 50/100/250 ms, default 100 ms, standard and throughput modes retained.
- Low-latency Adaptive publishes the initial physical batch before full analysis; Every batch remains exact and stop completes pending analyses.
- Conservative incremental physical-header filter evaluation, immutable built-in delta-state reuse and plain grid row object reuse.
- Bounded monotonic browser receive-to-grid latency: queue / processing / filter / grid, recent mean/P95/P99/max, backlog age, explicit Apply timing and live badge.
- New deterministic scheduler/latency/differential tests and loopback browser CI smoke; real paint and full-W2UI latency still unmeasured.

## RC89
- Record-aligned bounded live append/drain, sparse checkpoints and accelerated backlog scheduling.
- Adaptive IP/unified analysis cadence, snapshot indicator, Every batch override, final catch-up on disconnect even when no new bytes remain.
- Reader append cache race fix and PCAPNG structural prefix validation.
- Receive-array storage and full/deferred analysis counters, original limits and byte-exact download retained.
- 500k-record stress proof, production controller/fragment integration tests and actual WebSocket browser CI smoke.

## RC88
- Generated comments and expert findings for completed TCP PDUs, UDP application fragments (IR/JS) and reconstructed UDP IP datagrams (all engines).
- Message-owned metadata, completion-frame projection and exact sibling filters; separate packet/message counts and CSV.
- Expert occurrence navigation to original frame or exact message; readable comments/findings panel and application detail group.
- Wasmoon selected TCP PDU tree now uses the real worker, not IR-only detail.
- Actual PCAP end-to-end across IR, JS, Wasmoon; reindex/reset, probe suppression, PCAPNG and bounded indexing.

## RC87
- Wasmoon TCP desegmentation and dissect_tcp_pdus; shared sync/async PDU request state machine.
- Repeated PDU fields, exact source spans, physical-fragment suppression, route selection and explicit opt-in/out.
- Actual WASM differential tests and browser CI smoke; bounded probe work and documented replay limitations.

## RC86
- OID/REL_OID/EUI64/UINT_BYTES constructors and wire decoding for both Lua engines.
- add_packet_field typed values, exact variable spans and next offsets in Wasmoon and IR; ASCII text hex bytes and bounded stringz.
- Nested Tvb provenance, Wasmoon offset method and replay memory compatibility, fixed-layout parity.
- Four-frame PCAP, malformed and boundary tests, actual WebAssembly regression and browser CI smoke.
- Remaining encoding variants, range-less fields, other ProtoField kinds and automatic JS migration not implemented.

## RC85
- Unified Expert overview adds indexed Lua/Wasmoon/JavaScript expert findings to the existing built-in rules.
- Capture, severity, group, source, search, paginated finding groups and per-group frames, direct filter-preserving jump, explicit exact group filter and CSV.
- Plugin expert highlight fields, accepted physical packet-only events, bounded storage and opt-in JS tree/metadata API.
- Native fixed layout parity, real Wasmoon worker, real PCAP fixture and browser CI smoke.
- Reconstructed-message aggregation and unified native severity fields remain open.

## RC84
- Add generated packet comments for Compiled IR, actual Wasmoon and JavaScript including worker-safe UDP.
- Separate manual and generated annotations, combined comment filters and timed PCAPNG export.
- Add Wasmoon Expert group/severity detail metadata and example plugins for telemetry.pcap.
- Global plugin Expert aggregation and reconstructed-message comments remain open.

## RC83
- Add typed UInt64/Int64 arithmetic, wrap, binary codec, bit methods, full-width ProtoField masks and Watch in both engines.
- Add two-frame PCAP and 290 deterministic signed/unsigned arithmetic differential vectors for each engine.
- Exact decimal output; no class-based JS migration or typed numeric range filters yet.

## RC82
- Add typed Address constructors, comparisons, TvbRange, pinfo, FieldInfo and Watch in both Lua engines.
- Add actual Ethernet/IPv4/UDP PCAP fixture with IPv6/MAC payload, test and browser smoke.
- Preserve indexed address strings. No hostname resolution or automatic Address JS migration.

## RC81
- Add exact NSTime, time ProtoFields, endian timestamp extraction, arithmetic and Watch in both Lua engines.
- Include three-frame PCAP, plugin and Node/Wasmoon/browser regression tests.
- Exact timestamp attributes are decimal strings; date formatting/filtering and JS migration remain unsupported.

## RC80
- Wasmoon local Lua project loader supporting dotted names, directories and package init.lua, native require cache, explicit failures and unused module tracking.
- Named entry/module chunks for actual Wasmoon debugger, app activation preserves editor draft and passes module manifest.
- Real Wasmoon multi-file PCAP regression, dependency diagnostics and browser smoke test.

## RC79
- Field.new / FieldInfo native physical header value extraction for compiled IR and actual Wasmoon.
- Frame number field and migration, GUID and IPv6/CHAR compatibility improvements.
- Regression for repeated/missing values, source restrictions, debugger and real PCAP indexer, GUID endian/offset checks, Wasmoon actual WASM.

## RC78
- Release audit: Wireshark Lua API comparison and built-in protocol scope with explicit gaps.
- Folder import, relative Lua module paths and package init.lua resolution in IR/migration.
- Follow Stream auto-filter, copy and export text preview; property-grid copy; scroll/selection retention for time references.

## 0.13.0-rc.77 — Live WebSocket filter editing
- Live capture refresh uses committed query and preserves valid/partial/invalid draft and cursor. Queue explicit Apply, Enter and Reset during indexing, serialize against incoming batches.
- Add SSH/tcpdump → local Python WebSocket server example to searchable Help and README.

## 0.13.0-rc.76 — Sensitive OPC UA detail fields and layer ordering
- Opt-in Security setting for captured cleartext username-token passwords; exact payload ranges, strict UTF-8 and clearly labeled unknown-policy candidates. Encrypted tokens not decrypted; no password indexing.
- Stable packet detail layer order, optional reassembly reference groups; keep application fields and filter/column registry unchanged.
- Synthetic password PCAP and regression coverage.

## 0.13.0-rc.75 — Dialog usability and TCP Performance
- Responsive TCP analysis workspace: stream table, issue scope, separate chart/legend, direction statistics, measurement notes and cursor-to-frame navigation.
- Reuse the TCP grid during search, preserve selected stream and zoom, disable actions with no matching stream; close cleanup on Escape and filter navigation.
- Consistent shared dialog control wrapping, focus, accessible headings and analysis-grid resize; keep native dialog-specific geometry.

## 0.13.0-rc.74 — Searchable column editor
- Replace hidden browser datalist with explicit available/current column lists, searchable key/description/category and bounded paging.
- Full key, description and captured sample, editable title/width, explicit add/update/remove/reorder actions and immediate W2UI preview.
- Discover indexed OPC UA and other structured fields from active registry; keep saved indexed paths editable when absent. Existing profiles and settings schema unchanged.

## 0.13.0-rc.73 — Field byte ranges and legacy Lua bytes
- On-demand UA Binary field ranges; original-frame mapping only when uniquely proven, reconstructed service body otherwise.
- TRDP raw and XML dataset ranges including individual array elements, fragmented native TRDP message details; native TCP PDU detail replay.
- Lua-to-JS ProtoField.bytes and ftypes.BYTES; Wasmoon Proto.new, legacy display bases and no-valuestring ProtoField.new; real runtime parity checks.

## 0.13.0-rc.72 — Real-capture navigation and OPC UA recovery
- Direct frame navigation, temporary surrounding frame context without changing filters, restore action.
- Event Correlation evidence links and group double-click jump to overview; frame numbers, reference-relative seconds and CSV metadata.
- Bounded OPC UA TCP boundary recovery, gap separation, conservative unknown-policy service candidates and explicit diagnostics.
- New synthetic midstream fixture and app-controller regressions.

## 0.13.0-rc.71 — Multi-engine debugger and power-user log
- Real Wasmoon Lua line-hook replay with locals/upvalues, stack and capture-backed Memory Watch.
- JavaScript checkpoint replay via psDebug; shared source/watch/stack/breakpoint navigation, no claim of automatic JS single-step.
- Structured leveled log, minimum level, text search, existing psPrint compatibility, worker fast-path eligibility retained when logging disabled.
- Isolated replay workers, real-runtime tests, sample telemetry JS plugin.

## 0.13.0-rc.70 — Real WebAssembly Lua verification
- Embed pinned Wasmoon JS/WASM by default; optional CDN and authentic local pair retained.
- Real Lua 5.4 synthetic dissector self-test on engine selection, manual test button, staged failure diagnostics, isolated worker cleanup and explicit IR return.
- Real Wasmoon runtime tests with original telemetry capture, controller regression and Chromium smoke test with external requests blocked.

## 0.13.0-rc.69 — Industrial timing
- On-demand TRDP PD, PROFINET RT and EtherCAT timing streams, cycle references, tolerance, separate arrival and counter-consecutive statistics, sequence gap recovery and timestamp diagnostics.
- Interactive time series, histogram, sample and stream grids, packet navigation, indexed timing filters and CSV.
- Nanosecond synthetic capture, integration and regression tests; no inferred EtherCAT cycle counter or physical loss claims.

## 0.13.0-rc.68 — QUIC v1 and HTTP/3 foundation
- Native QUIC long header, public Initial and key-log AES-GCM Handshake/1-RTT verification with header protection and packet numbers.
- CRYPTO and STREAM reassembly, HTTP/3 frames, static/literal/Huffman QPACK, FIN-complete body rows and stream-ID transaction correlation.
- RFC 9001 vectors, independent synthetic crypto fixture, malformed inputs and application integration. Dynamic QPACK, migration, Retry, v2 and key updates remain unsupported.

## 0.13.0-rc.67 — Industrial Ethernet
- Native PROFINET RT class 1/2 and EtherCAT type-1 datagram decoder with indexed fields, raw I/O bytes and wire offsets.
- Expanded DCP including Hello, station/device properties, Set qualifiers and response errors.
- Industrial observations, protocol hierarchy, expert overview, synthetic 20-frame capture and regression suite.

## 0.13.0-rc.66 — HTTP/2
- Native duplex frame decoding over TCP and authenticated TLS ALPN h2, HPACK and CONTINUATION reassembly, stream-specific headers and bodies.
- Filterable virtual rows with contributing capture frames, compressed header byte highlighting and stream-ID transaction correlation.
- Local nghttp2/OpenSSL-generated PCAP, independent HPACK vectors, malformed-input and actual application-index regression tests.

## 0.13.0-rc.65 — TLS session analysis
- Expanded TLS records, Client/Server Hello, extensions, certificate metadata and Hello transaction latency.
- Local SSLKEYLOGFILE import for AES-GCM TLS 1.2/1.3, authenticated plaintext and decrypted handshake rows, no key persistence.
- Real local OpenSSL fixtures, independent AES-128 tests, malformed input checks, application integration and session details.

## 0.13.0-rc.64 — Industrial S7 communication
- Native TPKT, COTP class-0 and classic S7comm decoder; alternate TCP ports via Decode As.
- TCP and COTP reassembly, explicit S7ANY Read/Write Var fields, setup communication, error codes, positioned message details.
- Integrated S7 transaction correlation and response/service/result reporting, synthetic fixture, targeted and integration tests.

## 0.13.0-rc.63 — Narrow screens and touch controls

- Switch between protocol fields and packet or message bytes on phones. Preserve byte highlights when the hex layout changes.
- Adapt packet and debugger hex/ASCII to the pane width. Keep the current frame, filter and memory range while rotating.
- Fit menu panels to the viewport. Wrap synchronization, capture import and export controls. Stack virtual field examples and make Help topics horizontally scrollable.
- Keep source stepping within the debugger source pane. Bring watched memory into view on small screens.
- Add an emulated Chromium touch test to the real dependency workflow.

## 0.13.0-rc.62 — PacketExplorer

- Adopt PacketExplorer for the app, launcher, downloads and documentation. Preserve older storage keys and wire formats.
- Refresh Settings and the debugger. Add a sortable w2ui Watch grid, multi-term search, selectable call frames, scope-aware memory links and copyable data cells.
- Add movable and resizable application dialogs with maximize, restore, keyboard controls and per-dialog size persistence.

## 0.13.0-rc.61 — Lua debugger Memory Watch

- Add collapsible full-width hexadecimal/ASCII memory panel with byte clicks, decimal/hex offset jumps and bounded page navigation.
- Watch visible Tvb/TvbRange/ByteArray variables by original Lua name; follow selected range across forward/backward steps, preserve scope semantics and show independent buffers instead of guessing packet offsets.
- Record one compact selected payload and deduplicated bounded auxiliary snapshots; no per-statement packet copies, no capture/index changes or normal decode hooks.
- Add a real 1,301-byte UDP example, tests for large offsets and cross-page highlights, aliases and independent ByteArrays, lexical shadowing, memory limits, UI controller and reconstructed IP/UDP/TCP payload parity.

## 0.13.0-rc.60 — Fix Invalid Lua field on settings validation

- Treat exact registered protocol-presence catalog entries as valid even without a dot; keep namespaces mandatory for ordinary ProtoFields and reject reserved/native/prototype-root names.
- Preserve formerly rejected RC58/RC59 configurations through Settings save, export, import, startup and workspace validation. Merge current decoder catalog into exports made from a pre-activation settings draft.
- Regression reproduces `Invalid Lua field: cTelemetry` in RC59 and exercises actual compiler activation and settings handlers, real Chunked Telemetry PDU bytes, lowercase/mixed-case names and tree-only protocols. No runtime/converter changes.

## 0.13.0-rc.59 — Lua statement trace debugger

- Add a dedicated Lua debugger launched from Plugins → Debug for the selected packet or reconstructed application message. Recorded statement stepping, breakpoint navigation, reverse step, source file switching and original visible Lua variable names.
- Generate source hooks only in an independent debug compile. The normal IR hot path and native fixed-layout decoder remain unchanged. Preserve exact selected stage, bytes, route and packet metadata; reject individual fragmented/segmented payloads for framed routes.
- Bound trace memory (1,024 snapshots, 48 visible variables per snapshot, bounded previews); show original decode result/errors. No mutation of capture indexes, no runtime suspension or variable editing, no Wasmoon/converted-JS stepping yet.
- Include a real three-frame raw-IPv4/UDP debugger example and Lua module; regression checks cover scope shadowing, helper line attribution, cross-fragment UDP and reconstructed MEDIA payload parity, step navigation, error/limit handling and actual dialog controller.

## 0.13.0-rc.58 — Canonical reconstructed fields and protocol predicates

- Promote successful IP-reassembled UDP application decoding to a selectable virtual message row, preserve the full IP reassembly record and use application bytes for the tree / hex view.
- Eliminate duplicate unpositioned Lua/JS fields when the structured tree already supplies a byte range. Add selected-only Wasmoon tree details with original-buffer offsets; jump the bounded hex view to fields beyond its initial 16 KiB.
- Reorganize Settings → Plugins into General, Status and Debug tabs; preserve all existing controls, compact default layout and accessible keyboard navigation. Print logging and diagnostics remain functional.
- Resolve ordinary filter/column field names across packet, IP datagram, UDP application message and TCP PDU stages. Preserve explicitly qualified paths and original column stores; no new payload copies.
- Add autocomplete and presence predicates for registered Lua protocol abbreviations, JS IDs (qualified and bare) and Protocol Designer IDs (qualified and bare), in addition to existing native protocol names. Lua IR and Wasmoon compatibility shim publish accepted Proto markers, including tree-only decoding.
- Add real out-of-order IPv4/UDP fragmentation tests, direct datagrams, accepted no-field results, reject/incomplete inputs, zero/false values, named filters, reindex/disable reassembly and TCP message-row alias tests.

## 0.13.0-rc.57 — Lua print debugging

- Added bounded opt-in, session-local Dissector print log to Plugin diagnostics. Context includes engine, file, protocol, frame and decode stage where available. TCP native prefix probes are labeled. Clear and re-decode selection controls; no log content included in diagnostic exports.
- Compiled Lua IR print builtin, Wasmoon worker print bridge and Lua migration to the injected JS `psPrint(...)` function. Supported statement calls in packet, helper and static initialization code. JS plugin bulk worker decoding is bypassed while print capture is enabled, and restored when off.
- Included debug-print Lua/JS/PCAP example; tests for early rejection, format strings, nil, log bounds, actual capture, native desegment probes, native Lua shim, mock worker and mocked diagnostics handlers.

## 0.13.0-rc.56 — Tvb:bytes, ByteArray hex and Proto metadata

- Added read-only ByteArray views and hex formatting to the migration assistant; both native `tohex` and PacketExplorer alias `toHex` supported. Bounds, case and separator semantics (including literal percent characters) retained. No actual payload copy is needed in the generated JS.
- Compiled IR and legacy compatibility shim now accept full or sliced `Tvb:bytes`, preserve raw literal separators and support the alias. `Proto.name` (uppercase short name) and `Proto.description` are accessible and read-only; converter supports static metadata access including lower/upper initialization transformations.
- Included TVB hex example, 1,080 Lua/JS comparisons, native Lua shim checks and four real UDP PCAP frames.

## 0.13.0-rc.55 — Readable Lua-to-JavaScript output

- Simplified numeric-loop output: normal for (let …; …; …++) syntax; no synthetic bound for literals and provably stable numeric expressions; descriptive snapshot names for other bounds, shared safety check, constant-bound check at conversion time when possible.
- Precedence-aware arithmetic and comparison formatting, no repeated name comment for unchanged identifiers, name reuse across independent scopes.
- Added screenshot-based UDP example and 1,872 Lua/JS comparisons, seven captured packets and 36 native-Lua checks. All 53 Node regression commands completed without a logged failure.

## 0.13.0-rc.54 — Lexical Lua migration and classic TCP segment returns

- Correct false shadowed-call diagnostics for callable Tvb/TvbRange aliases, sub-TVBs and normal local redeclarations; receiver-specific DataView access and original-buffer-relative tree offsets.
- Retain safe names, alpha-rename actual or conservative generated-scope conflicts; preserve static and local helper captures, and separately bind reassigned formal parameters. Compiled IR preserves lexical declarations across closure capture and accepts single-local redeclarations.
- Correct classic zero-return rejection; translate valid numeric completion counts without guessing TCP framing. TCP segment decoding without explicit reassembly is a review note.
- Support chained TreeItem additions and avoid secondary diagnostics after an unresolved local binding. Add classic TCP source/generated JS/PCAP regression and native Lua 5.4 check.

## 0.13.0-rc.53 — Message rows / Protocol Fields

- Separate synthetic record IDs from physical frame IDs; route selection and context menus correctly.
- Populate application fields immediately from the selected message's index, expand the new context, then upgrade to its structured tree and reconstructed hex. Preserve fields and report errors if rereading bytes or creating the detail tree fails. Protect against stale async selections.
- Recover TCP PDU bytes directly from the indexed offset/length rather than invoking native desegmentation again.
- Extend the Node regression to the main grid click handler, real detail-record and hex functions, indexed-field fallback, file-backed captures, and out-of-order async selections. Add a browser DOM click gate for actual W2UI (not executed locally).

## 0.13.0-rc.52 — RC51 conversion fixes and native desegment API

- Fix all eight blocking issues in each original RC51 Lua media example. Translate dynamic framing + fragment functions into ordinary native DataView JS functions, keep buffer identifiers and namespace semantics, handle numeric modulo/math.min/max, loop-internal helper returns and zero/complete decoder return values.
- Support native TCP desegment requests in Compiled IR and generated JS, including exact missing byte counts, offset into the current TVB, availability flag and next-segment sentinel. Probe original contiguous segment ranges without publishing partial fields. Split a completed multi-message region by the explicit top-level Proto root spans when they form an exact partition.
- Main TCP media example uses native Wireshark-style requests; UDP is unchanged. The shipped JS files are actual converter output. Preserve the previous custom-framing TCP example under variants/.
- Add differential tests for the two original examples, the native example, exact-byte requests and nonzero offsets, complete real PCAP reassembly and converted JS/UI-model parity. Actual browser/real Wireshark execution remains unavailable locally.

## 0.13.0-rc.51 — Virtual application-message rows and Lua framing

- Add optional (default on) virtual message rows to the main grid; display per-message column overrides, lengths, nested trees and reconstructed bytes, including independent sibling messages completing in the same frame.
- Preserve physical capture identities, frame-based filtering/statistics/exports and an opt-out to the previous aggregated view. Message-level filters additionally evaluate the particular message, not sibling PDU fields.
- Implement PacketExplorer Lua Compiled IR extensions for dynamic message framing and UDP fragment descriptors. Preserve existing static TCP PDU support and provide equivalent Lua/JS media examples against the same binary PCAPs.
- Add executable JS and Lua integration tests exercising the actual reconstruction, column store, grid record builder/column renderers and selected-message details.

## 0.13.0-rc.50 — UDP message fragments and chunked media examples

- Add opt-in UDP message descriptor + dynamic framing registration, integrated with Unified Reassembly, completion-frame indexing, hierarchical selected-message detail and binary export.
- Reject missing/conflicting bytes, invalid/trailing framing, size and group-limit violations; keep normal UDP routes and RC49 TCP framing behavior.
- Add media UDP/TCP PCAP generators, golden values, JS dissectors, executable engine integration and browser regression scripts.

## 0.13.0-rc.49 — Consistent DataView names in generated plugins

- Preserve the original Lua buffer parameter (e.g. `tvb`, `buf`, `buffer`) as the JavaScript decoder's DataView identifier. Resolve the name at generation time, including numeric and 64-bit reads, lengths, text, TreeItem ranges and specialized helper accesses. If the identifier would collide with JS syntax, generated symbols or support functions, use `view` instead.
- No post-generation replacement, no extra DataView, adapter or alias on the packet path. The public positional decoder API is unchanged. Generated support functions use descriptive local `view` parameters. For TCP framing, use the actual PDU callback's first parameter.
- Regenerate 24 shipped JS migrations from their retained Lua sources; the existing unsupported field-string draft remains guarded. Add 104 execution comparisons, covering 26 source names, both bulk/detail and sliced DataViews, and verify PDU callback naming. See docs/qualification/history/TEST-REPORT.md.

## 0.13.0-rc.48 — Fix cold-start plugin initialization

- Move persisted-plugin auto-activation to the end of application module initialization. RC47 could enter unified reassembly while `coGroups` was still in its temporal dead zone; this prevented normal plugin startup. The original source-order failure is reproduced in the Node regression; the corrected order succeeds.
- Label JavaScript registration, packet/datagram/PDU decoding and selected-detail errors, including the plugin filename and original JS line/column where available. Distinguish Lua compilation from later activation/indexing failures. Include the app release in diagnostic exports and report JS registrations/rejections when Lua is disabled. No changes to the successful decode hot path or to the Lua-to-JS generator.
- Add cold-start regression, real PCAP worker diagnostics regression, and browser CI coverage for persisted plugins and source-located errors. Browser execution was unavailable locally. See docs/qualification/history/TEST-REPORT.md.

## 0.13.0-rc.47 — Compile Lua patterns during JS generation

- Specialize safe static literal and class replacements, constant substring indices, byte-oriented case/length operations, and simple non-empty gmatch captures into native JavaScript. Compile regex literals outside the packet decoder. Inline a pure one-argument string-chain helper called on a local variable; remove redundant checks on intermediate already-validated expressions.
- Complex static patterns use pre-serialized predicate tokens and the bounded matcher, never the pattern parser at packet time. Only genuinely dynamic patterns (e.g. supported gsub) include the runtime parser. General capture-type inference remains static. Native regex translation is deliberately restricted to safe shapes, with ASCII Lua classes, exact end-of-string matching and correct replacement escaping. Keep length and range checks.
- Use bounded Uint8Array/byte-to-string conversion for generated TVB raw/text reads; no per-byte concatenation or Windows-1252 decoding. Hoist reusable support functions. Regenerate shipped migration examples.
- 2,440 new differential cases plus RC46 regression and 19 targeted Node scripts; native Lua 5.4 cross-check. Three paired 100,000-packet worker-path runs: median 2.336 s → 0.737 s (3.17×), exact checksum agreement. See docs/qualification/history/TEST-REPORT.md for scope and exclusions.

## 0.13.0-rc.46 — Byte-oriented Lua string migration

- Fix method dispatch: string receivers are no longer incorrectly interpreted as TvbRange calls. Translate method and library forms of gsub, sub, len, upper/lower, match/find and bounded literal-pattern gmatch, including chained calls, named trim helpers and writable capture locals. gsub returns the string in scalar contexts and the replacement count in supported local multi-assignment. Keep the existing single-delimiter fast path.
- Reuse the bounded Lua pattern matcher in generated standalone JS, preserving byte semantics, Lua indexing, captures and replacement syntax; no unbounded JavaScript regex translation. Unsupported replacement callbacks/tables and dynamically typed capture patterns remain guarded.
- Add a reconstructed UDP/9999 Syslog-text fixture based on the reported screenshot: original Lua, unedited JS, PCAP, differential and native Lua tests, worker import/filter tests, and an unexecuted Chromium UI regression test for CI. Existing Lua packet indexing keeps the last repeated value; JS retains all values, while trees match.

## 0.13.0-rc.45 — Columns, dynamic TreeItems and native 64-bit reads

- Migrate supported `pinfo.cols.info` / `protocol` reads, writes, set/append/prepend/clear (including optional separator). Publish column overrides only when enabled (`columns: true`). Preserve source-local names and returned handles for dynamic registered field selections; translate generated flags on aliases. Support bounded initialization loops with global constants and static `string.format` / `tostring` / `tonumber` in the supported subset.
- Migrate uint64/int64 ProtoFields and fixed-width range reads using native DataView BigInt getters; `emit` accepts signed/unsigned 64-bit BigInts and stores exact decimal strings. The full-width Lua IR range read also uses native getters. Exact `int64(field)` display-filter conversion and large integer literals. No Number rounding; 64-bit masks, arbitrary UInt64 arithmetic/methods and general static calls remain unsupported.
- New attribute-message and wide-values integration fixtures; 42 attribute cases / 1,020 nodes, 14 wide cases and seven worker packets. Actual UI migration, both plugins on one capture (14 frames), existing modular and chunked TCP browser integration, and 13 targeted Node scripts pass. No new 200 MB performance measurement.

## 0.13.0-rc.44 — Lazy structured JavaScript dissectors

- Add optional selected-detail TreeItem API; no tree allocation in bulk decoding. Preserve field IDs, ranges, nested parent handles, generated/hidden metadata, custom labels and expert detail. Backward compatible with existing JS decoders.
- Extend AST migration to preserve supported TreeItem calls including local helpers and nested chunk/sample subtrees. Regenerate example JS. Lua and JS share detail UI adapters; PDU dialog reconstructs selected messages on demand and displays independent byte offsets.
- Add Node tree comparison, UDP tree/hex browser and full Chunked Telemetry Lua-to-JS browser integration to CI. 15 targeted Node and four browser tests passed. One paired 200 MB measurement, not a statistically reliable performance comparison.

## 0.13.0-rc.43 — Modular telemetry migration and Lua PDU status

- Resolve literal `require()` for imported, statically initialized local table-export modules; preserve module source, reject missing/cyclic dependencies, and provide entry-oriented migration UI. Recognize ordinary imports of non-dissector table-returning libraries.
- JS API supports a `transports` map for simultaneous TCP/UDP registration under one field namespace. UDP may be worker-safe, TCP is not. Scalar preference defaults are captured; editable preference UI and column display metadata remain unsupported.
- Report framed Lua matches and actual PDU decode counts/errors. Give a clear Compiled IR requirement instead of attempting unsupported legacy Wasmoon PDU execution.
- 41 Node scripts completed (engine-comparison benchmark excluded), three new browser integrations and existing worker regression passed. No new 200 MB benchmark or real Wasmoon/Wireshark/W2UI validation.

## RC42 — End-to-end chunked TCP Lua → JavaScript integration

- The canonical Wireshark `dissect_tcp_pdus` wrapper now automatically registers supported fixed/length-field framing in both Compiled IR and the migration assistant. Decode callbacks receive complete PDUs, not raw TCP segments. Repeated fields are preserved for framed Lua PDUs; legacy unframed Lua behavior remains unchanged.
- Added `examples/integration/chunked-telemetry.lua`, unmodified generated JS, synthetic PCAP, independent golden values/bytes and a detailed protocol/tutorial README. The example registers 17 filter fields (including enum labels and an expert-message field), decodes nested variable-length TLV chunks and signed little-endian samples, and checks malformed lengths.
- Full browser integration: actual plugin import, real capture parser, Lua reassembly, conversion UI/export, JS import/enable and re-decode, display filters, registry/diagnostics and byte-exact binary exports. 15 frames, five PDUs, 75 field entries / 109 scalar occurrences per engine; all values and source frame numbers matched. Fixed the busy-state gap during plugin changes. Framed Lua diagnostics count completion frames, not individual PDUs; the profiler counts PDU calls.
- 40 Node correctness scripts and three targeted browser tests passed (W2UI testdouble). No new 200 MB performance benchmark, no TShark/Wireshark executable, no Wasmoon or real W2UI test. Module conversion and arbitrary desegmentation remain open.

## 0.13.0-rc.41 — ASCII fields and named Lua helpers

- Migrate `ProtoField.string` / `stringz` with `base.ASCII`, optional label and description, plus `ProtoField.new` with `ftypes.STRING` / `STRINGZ`; zero-terminated strings preserve IR byte semantics.
- Support named functions assigned to `Proto.dissector`, procedural helpers taking a buffer, tree, static field/table or scalar parameters, locally forward-declared helpers, and bounded static simple-variable multiple assignment. Field-array aliases remain supported.
- Resolve local `Dissector.get` handles during migration and in the IR port registration path. Improve initialization/registration errors; an unbound raw function is not a Wireshark `Proto` or `Dissector` handle. TCP routes are preserved, but unknown PDU framing remains a blocking review item.
- 2,048 new differential comparisons, 21 Lua Node test scripts and existing Chromium porting smoke test passed. No new import benchmark.

## 0.13.0-rc.40 — Lua migration and aligned plugin rows

- Bounded static initialization, dynamic field tables, common pure local helpers, typed multiple assignments and helper returns, static pairs/ipairs, bounded while/repeat, single-literal-delimiter gmatch, dense packet-local list operations.
- Distinguish presentation notes from blocking TODOs. Retain generated and expert message field values; preserve original Lua comments and incomplete-output guard. TCP framing, modules, unsupported library/pattern operations remain manual.
- Settings plugin rows: dedicated right-aligned character count with fixed width, tabular numbers, separate status/name and responsive actions.
- 6,600 differential cases, 38 Node correctness scripts and two Chromium scripts (W2UI double); no new import benchmark.

## 0.13.0-rc.39 — Avoid empty analysis passes

- Build a conservative anomaly-input plan from populated column chunks / sparse values, not protocol or port assumptions. Only skip absent input fields; recompute after each unified-analysis rebuild and settings change. Standalone anomaly calls retain the complete scan path by default.
- Skip capture-tail timestamp scanning when no TRDP streams exist; preserve transaction diagnostics and all actual timing and diagnostic evidence.
- Publish unified stream IDs directly to one column per stream, including every IP fragment contributor, instead of allocating an array and looking up the field on every packet. Keep stream grouping and order unchanged.
- Five alternating 200 MB imports per release: median RC38 3.840 s → RC39 2.873 s; unchanged analysis settings, no plugins, W2UI testdouble.

## 0.13.0-rc.38 — Parallel re-indexing and TCP reconstruction

- Re-index enabled stateless `workerSafe: true` UDP JavaScript routes after plugin changes, for captures with at least 1,024 loaded frames and more than one configured worker. Reuse original file references, transfer compact typed metadata and merge field columns in frame order. Batch bounds: 16,384 frame positions or 8 MiB file span (a single oversized payload may exceed the latter). No per-record W2Grid update.
- TCP direction tasks reconstruct complete stream directions in a bounded worker pool; order, sequence wraparound, gaps and strict overlap detection use the existing core. Native and static custom PDU framing/decoding are performed in workers. Dynamic JS framing and JS/Lua post-decode remain on the main thread. HTTP duplex parsing and reconstructed IP datagrams retain the serial path. One-worker configuration disables the background paths.
- Profiling deltas for re-indexing are merged per completed batch. Failed JS worker batches mark affected routes with errors, without rerunning the failed code on the page. TCP reconstruction failure falls back to the existing native serial reconstruction. The worker pool has a 60-second task timeout.
- Performance diagnostics include `jsReindex` and `analysis.tcpWorkers`. No claim of a consistent TCP wall-clock speedup; see measurements.

## 0.13.0-rc.37 — Optional dissector performance statistics

- Per plugin/protocol/engine/stage counters and timings for JS worker/main and Lua IR; Wasmoon RPC aggregate only.
- Optional session-local profiling, off by default; reset, refresh, sorted table, JSON export. Existing registration diagnostics remain independent.
- Count actual calls, including repeated decoding and individual TCP PDUs. Lua detail-only rendering is excluded. Worker results are merged once per completed batch.
- Profiling disabled avoids per-call clock reads and statistics accumulation. Worker fallback/aborted batches remain visible in existing diagnostics but cannot contribute completed timings.
- 380,000-packet worker benchmark: off 3.484 s, on 4.121 s; both 1,520,000 fields verified, zero fallbacks, ~199.89 MB read. Single runs with W2UI testdouble.

## 0.13.0-rc.36 — Single-pass UDP JavaScript worker decoding

- Opt-in `workerSafe: true` on stateless UDP registrations: direct DataView/emit decode in the existing capture workers, transferred column blocks, global frame metadata, source/destination route precedence preserved. No second payload read for successfully worker-decoded packets. Existing JS plugins default to main-thread execution; small captures (<512 KiB), one-worker settings and plugin re-indexing retain the old path. Framed TCP and IP fragment completion retain the existing reassembly path.
- Worker registration/transfer/timeout failures preserve native packet decoding, mark eligible JS routes with `status=error` and a reason, and do not automatically retry those packets in the main thread. The failed worker is terminated. Existing 60 s batch timeout is not a universal plugin watchdog; trusted code only.
- Generated UDP migrations and telemetry/benchmark examples opt in. Performance & Storage load report includes `parallel.jsPackets`. Route registry shows eligibility. Per-plugin profiling and worker-based TCP reassembly remain future work.
- Measured with 380,000 UDP packets (199,880,024 bytes), four numeric values per packet: no plugin 3.257 s, main-thread JS 4.564 s, worker JS 3.895 s. Reader bytes 399,782,074 → 199,891,754. Worker run verified all 1,520,000 values and 380,000 worker calls, no fallbacks. Single-run Chromium/W2UI testdouble, two workers; no guarantee for real hardware.

## 0.13.0-rc.35 — Lua-to-JavaScript migration assistant

- AST-based migration of a conservative Lua subset to direct DataView reads, numeric emit IDs, static Maps, conditions and numeric loops.
- Preserve unresolved source with exact Lua statement text and line numbers; retain full original source. Incomplete drafts have a blocking registration guard.
- Settings plugin row/editor conversion, editable preview, download and offline batch CLI. No automatic execution or enable. TCP framing always requires manual review.
- Added differential and browser tests. Native decoding and JS runtime paths unchanged; RC34 worker integration deferred.



## RC34 — High-performance JavaScript dissectors

- Trusted `.js` plugin API v1: direct synchronous browser JavaScript, DataView, numeric field IDs, zero-copy cached packet views, reusable metadata and scratch slots, indexed `js.<id>.*` fields; registration, diagnostics and per-frame status. Import disabled by default; enable after trust confirmation. JS always disabled on bundle/workspace import. No Lua budget or sandbox.
- TCP fixed/length/custom PDU framing uses existing stream reassembly; complete messages exposed as `pdu.js.<id>.*`. Multiple PDUs per segment and split messages supported. JS routes match source or destination, destination wins conflicts. Existing capture/reassembly limits apply.
- See [JS-DISSECTOR-API.md](JS-DISSECTOR-API.md) and examples in `examples/js/` (UDP telemetry, length-framed TCP, variable framing, benchmark, 12-packet PCAP).
- 380,000 packet / 199,880,024 byte synthetic benchmark: 3.121 s disabled, 4.671 s enabled, 0.715 s JS indexing, four numeric fields on every packet. Chromium/W2UI testdouble, two decode workers, optional syslog/checksum disabled. Single runs; not a real-grid or user-hardware benchmark. Separate cached-file pass, not worker-integrated.

## RC33 — IR budget and Wasmoon loading

- Settings → Plugins → IR steps / call: 4,096 (strict), 32,768 (new UI default), 131,072 or 262,144. The budget applies independently to each packet/PDU/detail call; fixed-layout plans bypass it during ordinary indexing. Existing direct compiler API default stays 4,096, load-time budget stays 100,000. Higher limits can increase main-thread stalls; do not use untrusted plugins.
- Registered Decoder Routes identifies Native fixed layout vs Generic/optimized IR. IR export includes the selected budget; runtime diagnostics include the first failing frame and budget phase.
- Wasmoon 1.16.0: the online edition can use the existing pinned CDN or a user-selected authentic upstream `index.js` and `glue.wasm` pair (current session only). Load errors distinguish JS, WASM, shim and plugin initialization. Offline build remains IR-only. No automatic fallback; Wasmoon is a trusted-only compatibility backend with a partial Wireshark shim.
- Actual Wasmoon runtime and real W2UI remain unverified in this environment. No new 200 MB performance measurement.


## RC32 — Generated Lua TreeItems

- Compiled IR supports `TreeItem:set_generated([bool])`, returning the same item for chaining. Omitted or nil argument sets the flag; false clears it. Generated values stay filterable and are displayed with brackets in packet details. A field without a source byte range does not highlight bytes.
- `tree:add(field, nil, value)` and `add_le` now accept explicit computed values without a TvbRange. Nil itself is not a filter value. No changes to packet-time global variable rules or the legacy Lua engine.
- Example: `examples/plugins/compat-generated.lua` and `compat-generated.pcap` on UDP 32007. Filter `generateddemo.derived == 42`.

## RC31 — Syslog and decoder registration diagnostics

- Explicit UDP Decode As Syslog accepts readable log text without a valid PRI; no synthetic facility/severity is assigned. `syslog.msg.nonconformant` and `decode_as.reason` explain fallback. Binary/non-readable payloads remain rejected, empty payloads are reported separately. Standard automatic Syslog detection remains strict and optional.
- RFC 5424 Structured Data: preserve raw `syslog.structured_data`, index `syslog.sd.elements[N].id`, `.param_count`, `.params[M].name` and `.value`, with aggregate `syslog.sd.id`, `syslog.sd.param.name`, `syslog.sd.param.value` and `syslog.sd.count`. Supports multiple adjacent elements, repeated parameters, escaped quotes/backslashes/brackets, NILVALUE, absent MSG, UTF-8 BOM and parse warnings. Values remain strings. Bounded to 16 KiB, 256 elements and 512 parameters; not a full RFC validator. UDP only.
- Settings → Plugins shows registration status for every Lua file, active native/Lua TCP/UDP routes and on-demand per-route counts (matched, decoded, no fields, rejected/errors, other/pending, warnings, first reason/frame). JSON diagnostic export. Counts describe packet-stage decoding, not reassembled PDUs; legacy engine reports aggregate registrations. Native and Lua can both decode the same packet.
- Examples: `examples/syslog-9999.pcap`, `examples/syslog-structured.pcap`, `examples/plugins/diagnostics-9999.lua`. Set UDP 9999 → Syslog in Settings → Decode As.

## RC30 — Lua gmatch and generic iterators

- Support `for value in (payload .. "\t"):gmatch("(.-)\t") do ... end`, `string.gmatch`, method calls on strings, multiple captures and optional starting position. Uses the existing bounded Lua-pattern engine, with lazy iteration (no precomputed match array), empty-match progress and literal leading caret for gmatch.
- Generic `for` accepts supported iterator functions and optional state/control values; existing direct pairs/ipairs remain supported. Lua 5.4 closing values and the built-in `next` remain unsupported. Iterators created during initialization cannot be reused during packet decoding. This is not a full Lua interpreter.
- Example: `examples/plugins/compat-gmatch.lua` and `compat-gmatch.pcap`, UDP 32006. Filters: `tabdemo.count == 3`, `tabdemo.text == "[x][y]"`.

## RC29 — Lua buffers and standard constructor compatibility

- Support `Proto.new`, pre-initialized `proto.fields`, load-time `set_plugin_info` metadata (included in the IR export), and `ProtoField.new(name, abbr, ftypes.TYPE, valuestring, base, mask)` for existing types plus IPv6 and CHAR (numeric). Retain numeric values and enum labels; accept standard string/bytes constructor description positions. Display-base formatting is not reproduced exactly.
- Support ordinary multi-assignment and function multiple return values, including swap, nil padding, pre-evaluated table indices, and final-call expansion in argument lists. This is still a Lua subset, not a fully general multiple-return implementation (e.g. table constructors, varargs).
- `TvbRange:bytes()`, `raw()`, `offset()`, length/position properties, remaining length `-1`, read-only ByteArray views, `ByteArray.new` hex/raw, `len`, `get_index`, `subset`, `raw`, `tohex`, signed/unsigned integer reads, `tvb`, equality. No capture data mutation; synthetic byte arrays do not highlight unrelated bytes in the original capture. No extra data-source tab, mutating ByteArray operations or arbitrary encodings.
- `Dissector.get` and transport-table `get_dissector`/`try` for registered Lua protocols; `Dissector.get("data")` renders a raw-data detail node without extra indexed raw fields. Other built-in Wireshark/native dissectors, Field extractors and TCP `pinfo.desegment_*` remain unsupported. Reported/captured length distinctions and exact nested-Tvb offset semantics remain open.
- Try `examples/plugins/compat-buffers.lua` with `compat-buffers.pcap` on UDP 17777. Filter `bufferdemo.counter == 4660` or `bufferchild.first == 52`. These are synthetic fixtures using Wireshark API syntax. The original Wiki Trivial Protocol remains an external regression; broader real-world dissector parity is not established.

## RC28 — Wireshark Lua compatibility

- Support chunk-local load-time globals, text-only and nested tree items, text mutations, protocol/info column methods and a bounded scalar `add_packet_field` subset in Compiled IR.
- Build Lua tree text and byte highlight ranges only on selected-packet detail decode. Keep native fixed-layout fast path for normal packet indexing.
- Add independent compatibility demo and tests; verified unmodified Wireshark Wiki Trivial Protocol example in all three modes and via browser plugin import.

## RC27 — Lua IR enum mappings

- Accept integer and boolean ProtoField valuestring tables in Compiled IR; snapshot at activation using JavaScript Map.
- Register independent filterable `.label` fields without changing the original raw numeric/boolean values. Apply mapping after mask/endian decoding; constant `Unknown` for unmapped values.
- Support native fixed-layout and generic/optimized IR; add demo PCAP, plugin and regression tests.

## RC26 — TRDP PD PDU filter correction

- Publish complete UDP TRDP PD headers and XML fields (including scaled and raw data) in the `pdu.trdp.*` namespace. Reassembled IP datagrams publish on the completion frame.
- Rebuild PDU columns after XML plugin changes and reassembly resets; do not publish incomplete PDs. Skip the new indexing pass when no native TRDP column exists.
- Add browser regression using the original demo XML and PCAP, and fragmented/truncated fixtures.

## RC25 — Bidirectional Decode As hardening

- Explicit protocol dispatch on either original endpoint; no fallback to another native protocol on a matched rule.
- Packet-level `decode_as.*` diagnostic fields; saving active rules from Decode As also retries re-decoding loaded captures.
- Source-only, destination-only and both-endpoint regression matrix (63 cases), including conflicting standard ports. New test PCAP for UDP 32000 → TRDP PD.

## RC24 — Decode As

- Native TCP/UDP alternate-port overrides, rule validation, deterministic bidirectional precedence, Data override and persistent Settings tab.
- Apply to worker and direct decoder, packet detail, TCP application reassembly and existing captures; keep real port fields unchanged.
- Add help, synthetic example capture and Node/Chromium regression tests. No changes to W2Grid bulk insertion.

## RC23 — Stability and bounded live reception

- Release fully imported redundant receive blocks using the committed File; preserve original PCAP/PCAPNG bytes and complete-prefix export.
- Add configurable per-connection packet cap, preserve valid prefix when reception stops, distinguish receive errors in the LED, and flush pending data on disconnect.
- Make cross-block header assembly robust; stop the POSIX single-consumer stdin wrapper on disconnect/EOF without waiting for more tcpdump bytes.
- Add browser live-stability and Python pipe regression tests to CI. No change to native packet decoder or normal file-import bulk path. No rolling buffer or unlimited memory guarantee.

## RC22 — Release readiness: field reference and expert overview

- Add direct searchable/paged field reference, protocol selector, insert/apply examples and autocomplete fallback.
- Add on-demand grouped expert findings with capture/severity/search selection and context action to apply the precise capture-scoped display filter.
- Update visible version and fingerprint metadata to RC22.
- Preserve the import/decoder paths; run targeted core, browser and performance checks. Real W2UI remains unverified (network blocked).

## RC21 — TCP expert analysis and MRP / TRDP correlation

- Add capture-based keep-alive/ACK, suspected spurious retransmission, initial RTT, prior-send interval, and reused-port diagnostics.
- Decode common HSR/PRP supervision TLVs.
- Add on-demand MRP/periodic-TRDP arrival gap correlation with configurable cycle and event window.
- Keep UDP bulk path unchanged; add synthetic fixture and core/browser checks.

## RC20 — On-demand industrial communication analysis

- Network Analysis → PRP / HSR Redundancy: group observations by capture, PCAPNG section, source/destination MAC, protocol, HSR network ID and 16-bit sequence counter. PRP LAN nibble 10/11 and HSR lane ID 0/1 identify A/B; editable default pairing window 100 ms. Show both frame numbers, first observed B−A in milliseconds, observation counts, size mismatch, repeated observations and 16-bit modular gap candidates (including wraparound). The related-frame button navigates to the first observed counterpart. No payload-equivalence check, cross-capture pairing, automatic frame removal, supervision decoding or proof of packet loss. Gaps are per observed source/destination/lane and may be explained by capture filtering, traffic to other destinations, reset, reordering or a missing capture point. Unpaired events only get “Counterpart not observed” when the other lane has observations spanning the window. Compare timestamps only when capture points share a clock.
- PTP Correlation: correlate Sync / Follow_Up and Delay_Req / Delay_Resp within one capture section/interface, PTP domain, transport-specific nibble, sequence ID and source/requesting port identity. Default pairing window 2,000 ms, editable. Distinguish one-step Sync, missing or ambiguous observations. Display capture delta, protocol timestamp and sum of Sync/Follow_Up correction fields for matched two-step Sync, or Sync correction for one-step. Timestamp is a decimal seconds/nanoseconds string. Capture delta is neither path delay nor clock offset; receiver-side hardware timestamps are not inferred. No peer-delay correlation, profile-specific processing or absolute offset reconstruction.
- MRP Ring State Changes: record first observed state and transitions per capture interface, domain UUID and sender, with time since previous observed change and transition counter. This is not a measured traffic outage/recovery duration.
- LLDP Observed Topology: group latest advertisement by capture interface, chassis and advertised port; show system name, address, TTL, advertisement count and TTL=0 withdrawals. The diagram shows capture point to observed advertising port (first 20 visible rows), not physical links. No active topology discovery or TTL-based live expiry. No inferred receiving switch port.
- TCP Expert Info now includes existing fast retransmission, zero-window probe, window full/update, ACK-unseen, ambiguous RTT and analysis limit indicators. This is expanded presentation of existing analysis, not new keep-alive or spurious-retransmission detection.
- All four new modes are computed only when opened; support filtered/all capture scope, text search, bulk grid population and packet navigation. Analysis is bounded to the first 250,000 relevant observations in capture order and 50,000 output rows per invocation; omitted counts are displayed. No change to UDP bulk-decoder hot path. `examples/industrial-analysis.pcap` includes 20 synthetic packets. See TEST-REPORT for tests and limitations.

## RC19 — Industrial network observations and native decoders

- STP/RSTP/MSTP common BPDU fields, MST configuration and bounded MSTI records; LACP actor/partner and state bits.
- PRP-1 trailer detection (complete Ethernet frames without captured FCS, matching LAN nibble, suffix and LSDU size), HSR tag and encapsulated IP/transport decode. Frames are retained, not deduplicated. HSR/PRP supervision and legacy PRP-0 are not implemented.
- PROFINET MRP common/test/topology-change/link-up/down TLVs; raw unknown TLVs, and DCP header, Get selectors, station name and IPv4 parameters for supported blocks. No active device configuration; no exhaustive MRP/DCP options or full cyclic PROFINET IO.
- Modbus/TCP port 502: MBAP, function codes 1–6, 15/16, exception codes, register arrays, TCP PDU reassembly and transaction matching. Direction is inferred from server port. Other functions expose raw data. Native single-frame decoding reads the first complete PDU; use `pdu.modbus.*` for reassembled messages. No automatic register scaling or Modbus RTU.
- SNMP UDP 161/162: v1/v2c common request/response PDUs and bounded ASN.1 BER VarBinds with numeric OIDs, values and types. SNMPv3 and v1 Trap only recognized, not fully decoded; no MIB name resolution or decryption. Capture may expose community strings. Indexed paths such as `snmp.varbinds[0].value` and `modbus.registers[1].value` are filterable.
- PTPv2 message timestamp, requesting identity, Announce grandmaster/clock quality/steps fields; no new precision offset/delay algorithm.
- Network Analysis → Industrial Network Observations shows observed control frames and permits packet navigation. It is generated on demand, not a physical topology graph. Bulk grid path unchanged.
- `examples/industrial.pcap` includes thirteen synthetic frames and split Modbus TCP request. Run `node tests/industrial.mjs` and `python tests/industrial-browser.py`. See TEST-REPORT for measured checks and limitations.
- Field names are Wireshark-inspired, with selected exact aliases; not a full compatible dissector implementation. References: https://www.wireshark.org/docs/dfref/ and https://www.wireshark.org/docs/dfref/p/prp.html.

## RC18 — Standard header fields and stream timing

- Native Ethernet address pairs/OUI/group/local bits, VLAN priority/DEI/encapsulated EtherType, IPv4 version/header length/flags/DSCP/ECN/checksum, IPv6 version/hop limit/payload length/traffic class/flow label.
- TCP PSH/URG/ECE/CWR/AE/reserved flags, header length, checksum, urgent pointer, raw sequence/ACK aliases, next raw sequence (includes SYN/FIN and declared IP length), advertised window scaled only after observed negotiation; existing `tcp.seq`/`tcp.ack` remain raw. `tcp.flags.str` is a PacketExplorer flag-name summary, not the exact Wireshark rendering.
- UDP checksum and bad-length indicator. `tcp.time_delta`, `udp.time_delta`, `*.time_relative`, and `*.stream.pnum` follow the existing bidirectional per-capture stream IDs in capture order, with time in seconds and first timed frame delta zero. These timings are based on original timestamps, not clock-corrected timestamps. Basic stream IDs continue to group by endpoint pair, not by PCAPNG interface or VLAN.
- `frame.protocols` describes native packet dissection, not subsequently derived Lua, optional Syslog or reassembled application fields. `frame.interface_id`, `frame.interface_name` (when IDB if_name present) and 1-based `frame.section_number` available for PCAPNG; `frame.link_type` uses file LINKTYPE, not the Wireshark internal `frame.encap_type` enumeration. PCAPNG persistent indexes use a name sidecar; existing indexes without a sidecar are regenerated when first opened. Sidecar cache path not independently browser-tested.
- Optional IPv4/TCP/UDP checksum validation in Settings → Performance & Storage → analysis controls. 0 bad, 1 good, 2 unverified, 3 not present (IPv4 UDP zero). Raw values always available; validation disabled by default (including migrated profiles); reanalysis updates loaded captures. Transport validation skips incomplete datagrams, fragments, IPv4 options, IPv6 routing and jumbograms; IPv4 header itself can still be verified. No FCS verification or offload/partial checksum inference. Bad checksums do not exclude packets from reassembly. See https://www.wireshark.org/docs/wsug_html_chunked/ChAdvChecksums.html.
- Fixture: `examples/standard-headers.pcapng`; generator `tests/generate_headers_fixture.py`, core and browser tests `tests/standard-headers.mjs` and `tests/standard-headers-browser.py`.
- References: https://www.wireshark.org/docs/dfref/t/tcp.html, https://www.wireshark.org/docs/dfref/i/ip.html, https://www.wireshark.org/docs/dfref/f/frame.html.

## RC17 — Advanced display filters

- Raw bytes: `frame`, `eth`, `ip`, `ipv6`, `udp`, `tcp` with `contains` or byte slices; `data.data`, `udp.payload`, `tcp.payload`, `tcp.reassembled.data`, `ip.reassembled.data`. Reassembled TCP matches completed supported application PDUs (not arbitrary TCP streams); IP matches completed fragment payloads. Captured bytes only. Raw fields are read lazily from cached file windows; no extra per-packet data at import. Multiple reassembled PDUs on a completion frame are tested individually.
- Slices `[offset:length]`, `[offset]`, `[offset:]`, including negative offsets; invalid/out-of-bounds slices do not match. Structured OPC UA and DNS array paths remain independent.
- IPv4/IPv6 CIDR, `in {53, 514, 32000..32010}`, integer `&` bit masks, field-to-field scalar/array comparisons, `len`, `count`, `lower`, `upper`, `string`, textual comparison aliases, `any`/`all`, `===` and `!==`. Case-sensitive string equality/contains; `matches` remains case-insensitive JavaScript regex. Boolean/numeric comparisons allow `true == 1` and `false == 0`. Existing case-insensitive string filters may need explicit `lower()`.
- Raw filters can be used in named display filters and color rules, with asynchronous bitmap evaluation before bulk grid refresh. Raw predicates are not available in virtual fields or synchronous analysis contexts. Raw-to-raw comparisons, arbitrary disjoint slices, PCRE2, general arithmetic and complete Wireshark type semantics are not implemented. Set members require commas; only literal members/ranges/CIDR are supported.
- Reference: https://www.wireshark.org/docs/man-pages/wireshark-filter.html
- Tests: `tests/filter-rc17.mjs`, `tests/filter-rc17-browser.py`.

## RC16 — Native basic network protocols

- DNS: UDP and TCP PDU reassembly, compressed names with bounds/cycle guards, flags/counts, indexed Questions/Answers/Authority/Additional. Common A, AAAA, NS, CNAME, PTR, DNAME, MX, SRV, TXT, SOA and basic EDNS fields; other RRs retain bounded raw hex. Wireshark-style summary filters remain separate from indexed detail rows. DNS transaction links `dns.response_in`, `dns.response_to`, `dns.time` (seconds) on unambiguous matched unicast requests/responses. mDNS (UDP 5353) and LLMNR (5355) reuse DNS parsing and have protocol flags. No full DNSSEC/EDNS option parsing or multicast transaction correlation. DNS record decoding bounded to 256 total records.
- DHCPv4: BOOTP header, type and transaction ID, address fields, common subnet/router/DNS/NTP/hostname/domain/broadcast/lease/renew/rebind/vendor/client/parameter options, option overload, indexed TLVs and unknown raw options. DHCPv6: message header, DUID raw, IA_NA/IA_PD, IAADDR/IAPREFIX, DNS, ORO/status, bounded nested options and raw fallback; relay headers but nested relay message remains raw. DHCP indexed option limit 256.
- ARP: hardware/protocol fields, address probe, announcement and gratuitous indicators (Ethernet/IPv4); no duplicate-IP or response-time analysis yet. IGMP: versions, query response code/time, QQIC, QRV, suppress, checksums (raw), indexed v3 group records/sources. Existing multicast analysis aliases retained. MLDv1/v2 basic queries/reports and indexed sources. ICMP/ICMPv6: checksums (raw), embedded IP addresses on common errors, MTU, Neighbor/Router Discovery and bounded ND options. LLDP: ID subtype/value, capabilities and management address. Not full protocol coverage; no checksum validation in this release.
- Syslog: optional native UDP port 514 text decoder (common RFC3164/5424 headers and priority/facility/level, text, RFC5424 structured data). Enable in Settings → Performance & Storage → Syslog text decoding. Disabled by default, including migrated profiles; All on explicitly enables it. Reanalysis updates loaded captures, disabling removes derived fields. 16 KiB text limit per datagram; no TCP Syslog framing. Protocol column remains UDP; fields and packet detail identify Syslog. No extra payload reads in the default import path.
- Structured field names preserve zero-based array association, e.g. `dns.answers[1].address`, `dhcp.options[6].type`, `igmp.group_records[1].sources[0]`; discovered paths participate in main-filter autocomplete. Indexed basic fields use sparse storage to avoid large typed allocations for rare deep fields. Existing common IPv4/UDP Bulk path and native Lua compiler unchanged apart from field storage dispatch and excluding new native-protocol ports.
- New examples `examples/basic-network.pcap` and `examples/basic-syslog.pcap`, with deterministic generator in `tests/generate_basics_fixture.py`.

## RC15 — native Lua integer operators, raw payload filters and structured OPC UA arrays

- Compiled IR: `&`, `|`, `~` (binary XOR/unary NOT), `<<`, `>>`, and existing `//` with exact wide integer division. Lua operator precedence, signed 64-bit results, logical right shift, reversed negative shift counts and zero for shift magnitudes >=64. Wide integers use BigInt internally and serialize to decimal strings in emitted fields; IR JSON represents wide integer literals as `{int64: "..."}`. No deprecated bit/bit32 libraries added. General Lua integer compatibility is not complete (e.g. wide Tvb reads, pack/unpack, some library functions, floating/integer distinction, numeric table keys and loop bounds).
- Main display filter: `udp.payload`, `tcp.payload`, `contains`, `==`, `!=`, `matches`; quoted literals are case-sensitive UTF-8 bytes, hex literals use `01:02:ff` or `0x0102ff`. Regex uses case-insensitive byte-oriented text. Only nonempty captured segment/datagram payload is matched; no reassembled data or Ethernet padding. Payload is read on demand via cached file windows; no payload text copies during import; per-filter bitmaps cached. Named display filters supported; raw-byte filters are not supported in synchronous analysis, color rules, virtual fields or payload columns. Packet details show up to 4096 bytes of hex and support exact filters for complete previews.
- OPC UA: zero-based array paths preserve each structure's members; e.g. `opcua.parameters.nodes_to_write[0].node_id`, `opcua.parameters.nodes_to_write[0].data_value.value.value`, `opcua.parameters.results[0].status_code`. Nested arrays preserved; complete decoded JSON remains visible in Unified Reassembly. When multiple messages complete in a frame, indexed `opcua.messages[n].parameters...` paths distinguish them; short structured paths refer to the first message. The convenience aliases `opcua.value`, `opcua.node_id` and status summaries remain aggregate filters. Old flattened detailed paths are replaced by indexed paths. Indexing limited to first 256 elements per array, 4096 structured fields per message and 8192 catalog entries; original nested decoded object remains available subject to existing UA decode limits. No change to encrypted UA support.

## RC14 — Compiled IR string library

- `string.upper`, `string.lower` (ASCII/C locale), `string.format`, `string.find`, `string.match`, `string.gsub`, `string.pack`, `string.unpack`.
- Patterns are byte-oriented Lua patterns, not JS regex: character classes, sets, anchors, greedy/minimal quantifiers, captures, capture references, balanced and frontier patterns. `find` supports plain search. `gsub` accepts string/number, function or table replacement and optional maximum count. Matching consumes the existing instruction budget. Pattern limit 256 bytes, 32 captures, output limit 8192 bytes.
- Format supports common `%s`, `%c`, `%q`, `%d`, `%i`, `%u`, `%o`, `%x`, `%X`, `%f`, `%e`, `%E`, `%g`, `%G`, `%%` and bounded width/precision. Floating formatting uses JS rounding, not exact C printf parity. No `%a`/`%A` or locale-specific conversion.
- Binary pack/unpack supports explicit `<`/`>`/`=` endian, `bBhHlLjJTi[n]I[n]`, `f/d/n`, `cN`, `s[n]`, `z`, `x`, `!n` alignment. Defined native ABI: little endian; C int 4 bytes, long/Lua integer/size_t 8 bytes; default alignment 1. No `X` alignment-only directive or `packsize` yet. Unpacked integers must be JS-safe exact integers; nonfinite floats rejected. Use explicit endian and width for portable protocols. Decimal and hex byte escapes in source now supported.
- Local multi-assignment supports `local first,last = string.find(...)`, capture results, `local replaced,count = string.gsub(...)`, and `local id,value,pos = string.unpack(...)`. Only local declarations and these built-in multiple-return values are supported; arbitrary multi-return Lua functions, general multi-assignment, method syntax on strings, `gmatch` and argument-list expansion remained open at RC14 (see later RC sections). The next unpack position is 1-based. Parenthesized calls suppress extra returns.
- Existing packet-time persistent state restrictions and fixed-layout native decoder unchanged. The core packet decoder and bulk grid path are untouched. Trusted plugins only.
- Example: `examples/plugins/field-string.lua` / `field-string.pcap`, UDP 32006: two valid mixed-endian binary+text messages and one short packet. Filters: `strdemo.value > 0`, `strdemo.name == "PRESSURE"`.

# RC.11 — Lua while and repeat

- Add bounded conditional loops at load and decode time, including Lua repeat-condition scope, nesting, break and return.
- Add independent UDP 32003 demo and regression tests; preserve native and bulk import paths.

# RC.10 — Lua ipairs

- Direct `for i, v in ipairs(t)` loops at registration and decode time, including nested loops, break, return and nil termination. No changes to the native fixed-layout or bulk packet-loading path.
- Added field-ipairs.lua / field-ipairs.pcap and three-mode regression tests.

# RC.9 — Computed Lua table keys

- Allow indexed table assignment (`fields[i] = ...`) in Compiled IR, including load-time ProtoField arrays. Existing table limits, persistent-state protection and fixed-member fast path preserved.
- Added field-array.lua / field-array.pcap and three-mode regression tests.

# RC.6 — OPC UA service decoding

- UA Binary service headers, structured service parameters, typed values, status codes, subscriptions and standard notification ExtensionObjects.
- Automatic plaintext policy recognition, TCP/chunk reconstruction, request/response association, filter aliases and Info column names.
- RC5 live UI and RC4 bulk UDP loader preserved.

# RC.4 — Bulk UDP import

- Bulk typed-column transfer and dictionary remapping; no per-record W2UI add calls.
- Optimized common non-fragmented Ethernet/IPv4/UDP decode with native decoder fallback; fewer duplicate stream lookups and read-window copies.
- Open directly / Append directly bypass the preliminary time scan. Preview defaults off; time-scope import remains available.

# RC.3 — Performance recovery

- Merge analysis switches and Fast mode into RC.2 without removing the input-hardening checks or offline build guard.
- Open/drag-and-drop replace captures after confirmation; File → Append retains them. Live ingestion is unchanged.
- Clear stale analysis results when switches change; skip the redundant unified transport index when optional analysis is disabled.
- Workspace restoration can replace current captures after confirmation.

# RC.2 — 2026-12-14

- Feature freeze retained; analysis engine unchanged from RC.1.
- Integrated English quick-start and release notes.
- Portable UTF-8 test paths, explicit localhost/file browser smoke-test origins, Windows browser channels, pinned npm offline asset preparation with provenance.
- Re-ran eight Node scripts, native Lua shim and eight browser test scripts with W2UI test double.
- Project name, license, real dependencies, real capture and Windows validation remain release gates.

## v0.13.0-rc.1 — Feature freeze and input hardening

- PCAP version, timestamp fraction and captured-length checks, 16 MiB maximum captured packet size; stricter PCAPNG section, padding and interface-count checks. Invalidate previous persistent metadata index format.
- ZIP directory and local-header consistency, data descriptor checks, duplicate names and overlapping-entry detection before decompression; bounded preallocation and exact decompressed length/CRC.
- Lua aggregate source and AST complexity bounds; direct plugin and manifest size limits; unchanged restricted IR/native semantics.
- Optional offline assembly tool for authentic W2UI assets, with embedded license and SHA-256 provenance, legacy Wasmoon disabled. Actual upstream assets not bundled or verified in this environment.
- 50 targeted input hardening checks, offline build smoke test with test double, and rerun of previous compiler, protocol, workspace and loopback live tests. Actual W2UI/Wasmoon, Windows/file://, WSS, sustained live load and full security review remain release gates.

## v0.13.0-preview.12 — Continuous logical live captures

- One growing original PCAP/PCAPNG source per WebSocket connection; resumable metadata parsing, stable offsets, source frames and interface IDs.
- TCP application reassembly, IPv4/IPv6 fragment reassembly and TRDP cycle analysis across update boundaries.
- Follow live, pause display updates (reception continues), final flush after disconnect, open Communication Timeline/Signal Timeline/Dashboard refresh.
- Byte-exact original stream and workspace exports, session/workspace annotations and reference preservation.
- Real loopback WebSocket and workspace tests using Chromium and W2UI stub. Global analysis rebuilds and bounded memory remain; sustained live performance and actual W2UI/WSS remain unverified.

## v0.13.0-preview.11 — WebSocket live append

- Shared `loadCaptureFiles()` entry with optional `skipTimeFilter` and view preservation.
- Optional live append of only new complete records, 1/2/5/10 s cadence, serialized load, final flush after disconnect.
- Separate immutable virtual PCAP/PCAPNG chunks, preserving interface metadata and timestamp resolution; original raw stream can still be saved unchanged.
- Status badge, loaded/pending counts and duplicate-import prevention. Other modal dialogs defer loads.
- Real loopback WebSocket integration tests (W2UI stub); capture-specific reassembly across chunks is not supported.

## v0.13.0-preview.10 — WebSocket capture source

- File → Open WebSocket; binary PCAP/PCAPNG byte stream with arbitrary message boundaries.
- Complete-prefix buffering, snapshot import, clean-close import, stop/import and byte-exact download.
- Configurable receive limit and explicit text/framing error handling.
- Local Python example server and real WebSocket Chromium integration test with W2UI stub.
- No continuous grid updates, automatic reconnect or disk-backed receive buffer yet.

# Changelog

## 0.13.0-preview.9

- Bulk reset of displayed-only columns; preserve global virtual fields across definition changes.
- Bind column destinations per transferred worker batch; skip inactive XML indexing.
- Single-pass automatic timeline row collection below the track limit; retain bounded two-pass fallback for larger inventories.
- Analysis-stage timing in Performance Lab and JSON export.
- Reproducible Chromium workflow benchmarks at 10k, 100k and 1M UDP packets; 80-stream overflow and virtual-field regressions.

## 0.13.0-preview.8

- Automatic fixed-layout plans after Lua module initialization and persistent-state freeze; static field binding, fixed numeric reads, short-packet guards, expert messages and selected Info/Protocol expressions.
- Inline trivial module helpers returning a fixed numeric TvbRange read; no generated executable source.
- Per-protocol native/IR selection and export of recognized layouts. Conservative fallback to IR for unsupported shapes.
- Three-way differential tests and isolated decoder benchmark; browser regressions.

## 0.13.0-preview.7

- Fixed literal-range specialization for tree fields and numeric reads, reusable DataView, shared field validation/masks and safe literal binary constant folding.
- Preserve runtime tag checks, bounds and execution budgets; no executable JS generation.
- IR export includes specialization counts. Differential test and alternating-round microbenchmark included in CI.

## 0.13.0-preview.6

- Restricted Lua parser, lexical validation, AST and executable closure IR; binary DataView-based packet/PDU decoding without Wasmoon or hex conversion.
- Local literal require with dependency checking, cycle rejection, cached modules, built-in math/string subsets and persisted module role in bundles.
- Explicit trusted legacy mode, no automatic fallback. IR export and compiler diagnostics.
- Node and Chromium tests for modular telemetry, failure cases and core regressions; isolated decoder microbenchmark.

## 0.13.0-preview.5

- Wireshark-style Lua subset: Proto, ProtoField, TvbRange, ByteArray, nested Lua dissectors, expert messages and preference defaults.
- Lossless 64-bit field strings, packet/PDU context, English help and a telemetry fixture.
- Native Lua 5.4 and mocked worker bridge tests; real Wasmoon remains unverified.

## 0.13.0-preview.4

- Bidirectional linked time range and cursors across Communication Timeline, Signal Timeline and Dashboard; direct navigation and reset.
- Preserve exact programmatic zoom independently of the integer-pixel horizontal scrollbar.
- Versioned analysis workspace metadata in existing ZIP bundles: scoped original captures, profiles, annotation and source-frame references, clock models, tracks and four analysis settings groups.
- Restore into an empty capture session, validate metadata and model counts, require explicit Lua activation. Clear stale clock models when capture numbering changes.
- Add fresh-session ZIP roundtrip and time-view regression tests.

## 0.13.0-preview.3

- HTTP/1.1 request-aware body framing and dechunked payload export.
- Verified cleartext WebSocket upgrade, unmasking and fragmented-message reconstruction.
- Multicast observations explorer and IGMPv3 record/source associations.
- Readable names for 50 selected OPC UA service encoding IDs under explicit None assumption.
- Added synthetic HTTP/WebSocket/IGMP fixture and automated tests for filters and binary export; updated help and release gates.

## 0.13.0-preview.2

Development preview consolidating several items from the 0.12 and 0.13 roadmap.

- Source discovery, PTP support, clock traffic monitoring, corrected-clock signal comparison and transfer of timeline time range to signal plots.
- SOME/IP-TP: reassembly of single-segment-per-UDP-datagram messages on supported ports; conservative overlap and repeated-identity rejection.
- HTTP chunked framing, including trailers, with incomplete/malformed message detection (no dechunked body export yet).
- TLS: plaintext handshake reassembly beginning with a structurally valid Hello; no TLS decryption.
- OPC UA: explicit None-assumption MSG body assembly and numeric namespace-zero service encoding IDs, with key and sequence continuity checks. No full service decoding or encrypted-message handling.
- TRDP MD: multicast request to multiple observed unicast reply IPs; pending/timeout if no reply is observed, ambiguity for duplicate replies. No expected-replier project mapping.
- IGMP v1/v2 and v3 report fields, DHCPv4, LLDP, ARP/ICMP and TCP SACK blocks plus current ACK coverage estimate.
- New help topics and tests.

## 0.12.8

NTP matching and optional cross-capture event correlation after clock alignment. Existing single-capture correlation and original timestamps retained.

Earlier features include file-backed capture reading, columnar storage, model/display filters, plugin and bundle management, protocol designer, dynamic arrays, custom types, Lua/XML decoding, signal plots, TRDP/TCP analysis, transactions, topology, fingerprint comparison, event correlation, and multi-capture packet tracking.

## v0.13.0-rc.5
- Live toolbar: green connected LED, direct Auto-scroll toggle (shared Follow live state), preserve packet grid scroll across bulk live refreshes.
- Quiet live import lock for Open/Apply and toolbar controls; no disabled-opacity flicker.
- Skip redundant packet-grid rebuild on live follow if page is unchanged.

## RC7 — Plugin diagnostics

Settings → Plugins → Plugin diagnostics / debugging shows active and rejected Lua entries, dependencies, registered TCP/UDP ports, fields, matched/decoded/no-field/error/not-indexed counts, per-field emitted/indexed counts and up to five sample/error frame numbers. Refresh diagnostics recomputes from the current packet index; JSON export excludes raw payloads and decoded values. Recompile & re-decode retries all enabled plugins. Compiled IR isolates failing entries if the combined compilation fails; earlier accepted entries win conflicts. Wasmoon provides aggregate counters only. Counters are for packet-stage decoding, not reconstructed PDUs; no interactive Lua breakpoint debugger is included.

## RC8 — Numeric Lua for loops

Compiled IR now supports `for i = first, last [, step] do ... end`, nested loops and `break`. Safe integer bounds/steps only; zero step is a runtime error. Existing packet (4096) and load (100000) instruction budgets apply to each iteration, including empty loops. Fixed-layout decoders retain their native path; loop-bearing dissectors use the existing bounded IR. Generic `for ... in`, `while` and `repeat` are not supported. Repeated writes to the same field retain the last value (multi-value field indexing is not implemented here).

Example: import and enable `examples/plugins/samples-loop.lua`, then load `examples/plugins/samples-loop.pcap` (UDP 32001). Filter `samples.mean > 10` finds one packet; `samples.short` finds the intentionally truncated packet.
