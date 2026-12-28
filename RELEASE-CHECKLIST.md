# v0.13.0 — current publication gates

- [x] Feature freeze; RC153 application to v0.13.0 is version-only.
- [x] MIT selected, copyright holder Dirk Heinrich confirmed.
- [x] RC153 165 local checks and full automated external review (100 normal, 100 instrumented, six reference captures), independently revalidated.
- [x] Exact-build v0.13.0 local and external automated qualification: 165 local, 100 normal, 100 instrumented, six reference captures. Independent evidence validation completed.
- [x] Sustained synthetic live test on the target HP EliteBook 8470p (Core i5-3340M, Windows 10 Pro 22H2, 8 GB RAM). The 900-second Chromium loopback run for `fd7dfec` received 450,000 byte-exact frames, matched 225,000, and recorded zero faults. The sampled Chromium process group peaked at 709.4 MiB working set and 601.3 MiB private bytes.
- [x] Sustained local WSS loopback soak on the HP EliteBook using the current `index.html` SHA-256 `2bc14cd5aad52fe586413bf73456f774cf74a4b6630c4c6aaa7163959dcaa17f`: 900 seconds, 450,000 byte-exact synthetic frames, 225,000 matches, 849 resource samples, and zero faults. Peak receive allocation was 3 MiB; summed Chromium child-process RSS peaked at 759.3 MiB and cumulative CPU time reached 471 seconds. The instrumented browser accepted a self-signed loopback certificate, so this validates WSS transport and sustained analysis, not trusted-certificate validation or release-build qualification.
- [x] Actual Debian-origin live WSS loopback capture on the target HP EliteBook: when PacketExplorer connected, the Debian WSS server started `tcpdump -i lo` and streamed its stdout directly while generating eight local HTTP GETs via Python `requests`, eight UDP echo exchanges, and eight successful ICMP replies. This was not a saved-file replay. PacketExplorer decoded all 129 Ethernet frames (16 HTTP-field frames, 96 TCP, 17 UDP, 16 ICMP) and saved the exact byte stream; tcpdump reported zero kernel drops and the browser recorded zero application faults.
- [x] Owner accepts the Debian 13 WSL2 live `lo` capture as sufficient live/WSS release-preview acceptance. No industrial device or physical capture-adapter test is required for v0.13.0; the completed loopback procedure and measured results are recorded above.
- [x] W2UI 2.0.0 upstream MIT notice recorded and wired into offline builds. See [dependency review](THIRD-PARTY.md).
- [x] Private staging CI and genuine W2UI browser screenshots reviewed: smoke, documentation review, and reference comparison passed. The real-dependency matrix passed on retry across Ubuntu Chromium, Windows Chrome, and Windows Edge after one initial Ubuntu Playwright click timeout. Desktop/mobile screenshots showed no release-blocking visual issue. [Smoke](https://github.com/dirk4000/PacketExplorer/actions/runs/52326546765), [dependency matrix and screenshots](https://github.com/dirk4000/PacketExplorer/actions/runs/52332117156), [reference](https://github.com/dirk4000/PacketExplorer/actions/runs/52326815418), [documentation](https://github.com/dirk4000/PacketExplorer/actions/runs/52326819736).
- [x] Exact-build automated requalification of `fd7dfec`: 165 local checks, 100 normal and 100 instrumented Chromium checks, and six tshark 4.6.4 captures with 1,210 matches and 71 wire-verified adjudications. The qualification applies to the recorded application and test-suite hashes.
- [x] Align the Lua attribution with the source recorded for the published Wasmoon package. See [dependency review](THIRD-PARTY.md).
- [x] Exact-build qualification after the Lua notice update in `1e4389b`: 165 local checks, 100 normal and 100 instrumented Chromium checks, and six tshark 4.6.4 reference captures (1,210 matches, 71 wire-verified adjudications). Local review evidence: `reports/PacketExplorer-Release-Review-20261228-143924-003611.zip`.
- [x] Reproduced the recorded Wasmoon `glue.wasm` byte for byte with Emscripten 3.1.50; identified linked Emscripten, musl and LLVM compiler-rt components and included their complete notices in HTML and `WASMOON-NOTICES.txt`.
- [x] Exact-build qualification after adding the linked runtime notices: 165 local checks, 100 normal and 100 instrumented Chromium checks, and six tshark 4.6.4 reference captures (1,210 matches, 71 wire-verified adjudications). Local review evidence: `reports/PacketExplorer-Release-Review-20261228-154956-304103.zip`.
- [x] Owner confirms PacketExplorer and its bundled example/test content, including synthetic capture data, were generated for this project with GPT 6.2 SOL. Protocol specifications are linked as references rather than bundled; no unresolved third-party distribution-rights item is identified. Dependency licenses and notices are documented in [THIRD-PARTY.md](THIRD-PARTY.md).
- [x] Owner explicitly authorizes publication of the v0.13.0 development preview (2026-12-28). Create the tag and publish the reviewed release artifacts from this candidate.

# RC153 – current publication gates

- [x] Feature freeze: only release preparation and export portability fix since RC152.
- [x] Owner-selected MIT; copyright holder Dirk Heinrich confirmed; LICENSE.txt filled.
- [x] RC152 targeted retests reported successful by owner (not independently verified report).
- [x] RC151 reference and timed live evidence verified for RC151 only.
- [ ] Exact-build RC153 full uninstrumented Chromium suite and coverage; reference comparison.
- [ ] Representative real hardware / long live capture and resource review.
- [ ] Private GitHub staging CI, genuine browser screenshots and dependency provenance.
- [ ] Owner confirms distribution rights and explicit public-release approval.
- [ ] Final v0.13.0 build qualification and tag; release and Pages deployment.

# RC139 final acceptance checklist

- [x] Exact-build local qualification (164/164) and local coverage (149/149 instrumented commands).
- [ ] Exact-build full uninstrumented Chromium suite, real W2UI and timed live soak.
- [ ] Separate full Chromium coverage, recomputed from actual snapshots.
- [ ] Installed tshark comparison, all six frozen captures; differences must be investigated.
- [ ] Representative hardware/long live/WSS resource trend and screenshots.
- [x] MIT selected by owner.
- [ ] Confirm copyright holder, rights, third-party notices and explicit publication approval.

The combined review verifies the automated external evidence only. No automatic public release.

# RC136 – additional robustness gates

- [ ] Exact-build local stress and fault-injection evidence, repeated code coverage.
- [ ] Exact-build normal Chromium suite including timed actual W2UI live soak, complete evidence.
- [ ] Optional longer target live soak and browser memory/CPU trend review (managed cache limits alone do not prove heap stability).
- [ ] External reference validation and remaining release qualification.

# RC135 – measured coverage and external reference

- [ ] Complete local Node regression and exact-build coverage report.
- [ ] Complete normal Chromium regression (retain uninstrumented timing evidence).
- [ ] Chromium coverage run reviewed; distinguish page coverage from workers and unmapped source.
- [ ] External tshark reference comparison resolved; independent wire corpus alone is insufficient.

# RC134 – zusätzliche verbindliche Prüfungen

- [ ] Exact-build local qualification including RC134 analysis corpus, sibling correlation and evidence gates.
- [ ] Exact-build default Chromium report (36 commands), including real-W2UI workflow and RC133 corpus.
- [ ] Independent protocol validation and hardware/live acceptance remain required.

# RC133 quality gate

- [x] Local frozen inventory and detail corpus, including injected caught exception.
- [ ] Actual W2UI corpus gate, exact RC133 complete Chromium report and coverage evidence.
- [ ] Independent wire-reference checks, real plugin/live hardware and remaining rights/notice gates.
- [ ] Owner-approved publication only after all gates.

# RC131 bugfix gate

- [ ] External RC131 actual-W2UI SDU context regression and complete Chromium report.
- [ ] Rebuild final v0.13.0 after approval; prior v0.13.0 staging superseded.

# v0.13.0 publication checklist

- [x] Feature freeze, RC130 user-reported green.
- [x] MIT selected by project owner.
- [ ] Copyright notice and distribution rights confirmed.
- [x] v0.13.0 local qualification: 142/142 passed.
- [ ] Exact-build v0.13.0 Chromium report.
- [ ] Dependency provenance and notices; real offline edition if claimed.
- [ ] Representative sustained live capture, hardware memory/CPU/WSS and independent reference checks.
- [ ] Private GitHub staging CI and actual screenshot review.
- [ ] Name/rights review and owner approval to publish.
- [ ] Tag and publish as a development preview.

# RC130 freeze candidate

- [x] RC128 Windows Chromium: 28/29 passed; obsolete test expectation identified, before cache check.
- [x] Scoped correction to the IR cache browser gate; separate Wasmoon gates retained.
- [x] Feature scope frozen for release review.
- [ ] Exact RC130 Chromium quick/full suite; specifically verify Lua cache parity, reassembly toggles and native Wasmoon switching.
- [ ] Review representative sustained live capture and browser resource usage, independent reference tests, dependencies and owner license/publication approval.

# RC129 release qualification

- [x] 142 local checks passed in the bundled qualification summary, including 135 Node commands, 2 actual native Lua 5.4 tests, 34 staged documentation pages and 1,154 local links, deterministic manifest/integrity checks and Lua replay pressure regression.
- [x] RC126 user-reported successful external test; no assumption that this certifies later builds.
- [ ] Exact RC129 Chromium quick suite (29 commands) or expanded full suite, matching both build and test-suite SHA-256. RC127 and RC128 external acceptance still unconfirmed.
- [ ] Representative sustained live capture, actual JS heap/process memory, CPU and real WSS performance. Simulated receive/commit and algorithmic soak checks are not equivalent to this.
- [ ] Authorized protocol/reference comparisons and independent dependency/security review.
- [ ] Project license, owner rights, trademark/name and third-party notice approval. Do not publish solely on the basis of passing local checks.
- [ ] RC130 feature freeze, final release assets and owner-approved repository/tag/Pages publication.

# RC99 release readiness

- [x] Deterministic detail model regression, including 1,000-byte OPC UA array.
- [ ] Real W2UI multi-selection, splitter, clipboard and regex interaction (external Chromium test).
- [x] Actual embedded Wasmoon runtime and production engine-selection adapter accept standard native TCP plugins; custom framing remains unsupported.
- [x] Engine/budget/asset/reload/bundle guards, existing persisted-source limits and reserved namespace checks; explicit Wasmoon trust prompt for new enabled/edited source.
- [x] Automated three-engine scoped matrix for supported decoding, debugging, comments, Expert Info, reassembly, errors and export; see PLUGIN-VALIDATION.md.
- [ ] Genuine browser UI acceptance, authorized representative older Lua/JS projects, broader bounded fuzzing and independent security review. No hardened runtime isolation guarantee.

# RC95 release readiness
- [x] Numeric bitmap differential checks; equal masks across three synthetic benchmark sizes.
- [x] Explicit Apply interaction telemetry with deterministic queue/frame/cancellation tests.
- [ ] Real W2UI clicking, foreground rendering latency under load, actual WS/WSS, CPU/heap/RSS and 2-hour capture test on representative hardware. No release certification from synthetic kernel measurements.

# RC94 release readiness
- [x] Consistent OPC UA physical/reassembled header validation; independent raw header values/ranges and selected capture-prefix tests.
- [x] Local differential validator and manual CI workflow with explicit field coverage, strict failure statuses and private-by-default output.
- [ ] Real tshark comparison on bundled synthetic captures and authorized reference captures, including midstream/gap scenarios. No real reference comparison run locally.
- [ ] Previous real browser, live performance, license and publication gates.

# RC93 release readiness
- [x] Second professional UI pass in six high-use analysis dialogs; 124 existing ID/tag contracts preserved, four selection-dependent Copy actions.
- [ ] Real W2UI 1440/430-viewport dialog test, clipboard integration, screenshots and review; no visual acceptance claim yet.
- [ ] Protocol reference comparisons with authorized real capture corpus and Wireshark/tshark remain pending.

# RC92 release readiness
- [x] Shared professional UI layer, desktop Analyze groups, mobile single column menu, keyboard resize, labels and focus treatment. All original actions retained.
- [ ] Genuine W2UI visual acceptance, mobile and desktop layout, real screenshots; targeted polish after review.
- [ ] Full existing release gates remain open as listed in RELEASE-ROADMAP.md.

# RC91 release readiness
- [x] Illustrated introduction, complete user guide retained, synthetic topology capture and reproducible native graph exports.
- [x] Static GitHub Pages review build, documentation link check and full Node regression.
- [ ] Execute genuine browser screenshot workflow, review every image and publish selected screenshots.
- [ ] Approve the project license and third-party distribution, verify supported browser/OS matrix and real performance on reference hardware, then publish the release and Pages site.

# RC90 release readiness
- [x] Configurable low-latency intervals, fast initial physical publication, full-analysis fallback and final catch-up.
- [x] Conservative incremental filter/delta/row equivalence and bounded browser-side telemetry with explicit Apply queue timing.
- [ ] Foreground full-W2UI 50/100/250/1000 ms comparison on real hardware; P95 target under 100 ms at low load; inspect derived-analysis delay and browser paint separately.
- [ ] Re-run real browser CI smoke, WSS, real-world large and multi-hour sessions; latency not guaranteed under sustained load.

# RC89 release readiness
- [x] Bounded record-aligned queue drains, exact PCAP/NG continuation, raw save SHA-256, structural prefix rejection, cached-tail race.
- [x] Adaptive and exact analysis modes, last deferred fragment index and final-analysis-only path, 500k-record synthetic transport/metadata stress.
- [ ] Real browser UI and measured multi-hour WebSocket/WSS/reference-hardware test; no browser RAM or CPU claim, no unbounded capture or true incremental unified analysis.

# RC88 release readiness
- [x] Reconstructed events from all three plugin runtimes, bounded completion-frame projection, exact virtual row filters, CSV/PCAPNG and repeat/reset checks.
- [ ] Real Chromium UI test (CI included); Wasmoon custom UDP application fragmentation, stateful replay and earlier release gates.

# RC87 release readiness
- [x] Actual Wasmoon TCP probe/partition/field tests plus existing IR/JS tests.
- [ ] Real Chromium UI test, live capture performance and stateful Lua replay semantics; FIN and arbitrary resync unsupported.

# RC86 release readiness
- [x] Additional ProtoFields and add_packet_field documented subset in both Lua engines.
- [x] 93 Node workflows, actual WASM, native differential, PCAP fixture and exact spans/offsets.
- [ ] Real browser UI verification; full text/time codecs, additional types and previous release gates.

# RC85 release readiness
- [x] Physical-frame expert aggregation from existing built-in rules plus Lua/Wasmoon/JS; grouped navigation and CSV.
- [x] Production PCAP indexing, plugin filter fields, native and real WASM runtime regression.
- [ ] Browser UI smoke (CI included), reconstructed-message expert aggregation, remaining ProtoField coverage and previous release gates.

# RC84 release readiness
- [x] Generated comments in both Lua engines and JS, including worker-safe UDP, combined filter, PCAPNG export and separation from manual annotations.
- [x] Expert metadata in actual Wasmoon selected details; IR group expansion.
- [x] 91 Node workflow invocations, focused worker, PCAPNG and real Wasmoon regressions.
- [ ] Real browser UI verification; global plugin Expert aggregation, reconstructed-message annotations and previous release gates.

# RC83 release readiness
- [x] Local modules in actual Wasmoon Lua 5.4 runtime; nested project, cache, failure cases, actual PCAP, and module stack source replay.
- [x] Application project manifest, dependency state, previous compiled IR and regression checks.
- [ ] Real Chromium/W2UI folder import/debug and recovery (executable absent here); Wasmoon native TCP desegment, full time formatting/filter semantics and prior protocol/security/license gates.

# RC79 release readiness
- [x] Field / FieldInfo value subset, native packet input, frame number and GUID fields, Wasmoon IPv6/CHAR; IR/Wasmoon and applicable JS migration tests.
- [x] 86 Node workflow commands, real WASM runtime and production PCAP indexer.
- [ ] Real W2UI browser smoke and user capture, module support in Wasmoon, full FieldInfo/Field semantics, time types and prior release gates.

# RC78 release readiness
- [x] Folder import and module path/init.lua resolver; actual IR and JS conversion regressions.
- [x] Follow stream filter/preview copy and export, property grid copy, reference scroll and committed query preservation.
- [x] 85 Node regression commands; Wireshark API/protocol gap assessment in RELEASE-AUDIT.md.
- [ ] Real W2UI browser smoke (Chromium executable absent here), real capture comparison, previous security/license/offline gates.

# RC77 release readiness
- [x] Live append preserves draft; queue explicit filter requests, no automatic input reset.
- [x] SSH/tcpdump example in Help and README; 84 Node regression commands.
- [ ] Real browser/W2UI live typing and remote machine validation.

# RC76 release readiness
- [x] Optional password display, exact byte ranges and no password text indexed.
- [x] Layer ordering, optional reference metadata and 83 Node regression commands.
- [ ] Real browser/W2UI interaction and user capture check.

# RC75 release readiness
- [x] TCP Performance layout, issue filtering, direction metrics, frame navigation wiring, shared dialog usability and grid resizing.
- [x] 37 static dialog structure checks and 82 Node regression commands.
- [ ] Browser and real W2UI visual verification including small/resized dialogs; real user TCP capture and capture-time performance benchmark.

# RC74 release readiness
- [x] Explicit field and current-column lists, search, categories, bounded result paging and selected field sample.
- [x] Draft add/edit/reorder/remove and preview, existing settings validation, tests for discovered and saved indexed fields.
- [ ] Real browser/W2UI layout and interaction, mobile native select behavior and user feedback.

# RC73 release readiness
- [x] OPC UA service byte offsets, TRDP raw/XML dataset, selected native PDU detail replay.
- [x] Legacy ProtoField.bytes parity across IR, converted JS and actual Wasmoon.
- [ ] Real browser/W2UI and user capture/plugin validation; not every field of every built-in dissector carries a wire offset.

# RC72 release readiness
- [x] Frame navigation without filter mutation; correlation evidence and reference-relative time.
- [x] OPC UA midstream recovery and TCP gap separation; unknown policy candidate marked and excluded from transaction correlation.
- [x] Synthetic fixture, negative cases and application regressions.
- [ ] Real user-capture comparison and real browser/W2UI check; other TCP protocols have not gained midstream recovery in this release.

# RC71 release readiness
- [x] Actual native Wasmoon hook trace with locals, upvalues, call stack, source and payload memory; JS checkpoint trace and level-filtered logs.
- [x] Real runtime/worker-adapter and regression tests, sample plugin, documentation.
- [ ] Real browser/W2UI and user capture testing; previous offline/licenses/release gates remain open.

# RC70 release readiness
- [x] Actual Wasmoon 1.16.0 WASM execution, telemetry dissector, selection controller, embedded asset hashes and failure handling exercised under Node.
- [ ] Chromium/Firefox/Android actual runtime and real W2UI; full transitive license review.
- [ ] Previous offline W2UI and industrial protocol release gates.

# RC69 release readiness
- [x] On-demand industrial timing model, capture-order timestamp precision, stream separation, modular counters, gap recovery, filters and CSV.
- [x] Synthetic nanosecond fixture, bounds and cancellation, controller integration, regression suite and isolated timing benchmark.
- [ ] Real browser/W2UI verification and real industrial capture comparison, large capture end-to-end memory/performance.
- [ ] Previous offline, licensing and release gates; persistent timing profiles and more EtherCAT topology context are not implemented.

# RC68 release readiness
- [x] QUIC v1 protected packet inspection; public Initial and supported key-log Handshake/1-RTT; HTTP/3 frames, static/literal QPACK and stream correlation.
- [ ] Dynamic QPACK, connection ID rotation/migration, Retry, v2, ChaCha20, 0-RTT, key updates and full protocol validation.
- [ ] Real QUIC endpoint capture corpus, large trace performance, real browser/W2UI, and previous release gates.

# RC67 release readiness
- [x] Passive native PROFINET RT/DCP and EtherCAT Ethernet analysis, indexed filters, exact offsets and bounded malformed-input handling.
- [ ] Verify on real PROFINET/EtherCAT captures, compare with an independent analyzer, measure large industrial trace performance and test real browser/W2UI.
- [ ] GSDML/IOCR, full IRT/alarms, EtherCAT mailbox/CoE/PDO semantics and expected WKC; previous release gates remain open.

# RC66 release readiness
- [x] HTTP/2 frame and header decoding, HPACK, stream-specific bodies and HTTP/2 transaction matching over TCP and supported authenticated TLS.
- [ ] Real browser/W2UI verification and independently captured HTTP/2 corpus; broader protocol conformance and negative-case checks.
- [ ] HTTP/1 Upgrade, HTTP/3/QUIC, complete HTTP/2 state and flow-control validation; previous offline, license and industrial release gates remain open.

# RC65 release readiness
- [x] TLS record/Hello/certificate metadata, transaction timing and key-log AES-GCM decryption for TLS 1.2/1.3 with local test captures.
- [ ] Real W2UI browser verification of key dialog, secure origins and sensitive plaintext handling; external TLS fixture corpus.
- [ ] CBC/ChaCha20/CCM, renegotiation, TLS 1.3 early data/HRR/KeyUpdate, HTTP/2 and QUIC/HTTP3 are deferred.
- [ ] Release gates from RC64: offline build, dependency/license review, real industrial and sustained live capture tests.

# RC64 release readiness
- [x] Classic S7comm, TPKT/COTP, Read/Write and Setup, S7 transaction matching, synthetic test capture.
- [ ] Real PLC or independently captured S7 traffic comparison against tshark; browser integration on real W2UI; S7comm Plus not included.
- [ ] Remaining offline, dependency/license, performance and reference-hardware release gates.

# RC29 release readiness

- [x] Standard field constructor, multi-assignment/return, read-only ByteArray, Lua subdissector dispatch; 54 targeted checks.
- [x] All 28 Node scripts; original Wireshark Wiki Trivial example through plugin import; synthetic UDP fixtures for new capabilities.
- [x] 200 MB / 380,000 packet import with W2UI testdouble, no active Lua plugins.
- [ ] Broader external corpus, native built-in dissectors, TCP desegmentation, real W2UI and user-machine verification.

# RC28 release readiness

- [x] Load-time globals, common tree and column API calls; unmodified Wiki Trivial example through plugin import.
- [x] 27 Node scripts, targeted browser regression, 200 MB import with W2UI testdouble.
- [ ] Broader external dissector corpus, real W2UI and user machine tests.

# RC27 release readiness

- [x] Numeric and boolean enum mappings in Compiled IR, numeric and label filters, native and generic parity.
- [x] 26 Node scripts and targeted Chromium enum regression (W2UI double).
- [ ] Real W2UI, large enum capture benchmarks and reference-machine gates remain open.

# RC24 release readiness

- [x] Decode As settings, alternate ports, worker/direct parity, TCP reassembly and re-decoding already-loaded files.
- [x] All 25 Node scripts, targeted Chromium W2UI-double test, 200 MB / 380,000 packet regression with no mappings.
- [ ] Real W2UI, long-running live capture and reference-machine gates from RC23 remain open.

# RC23 release readiness

- [x] Feature freeze, bounded per-connection live reception, committed-block release, byte-exact export and idle POSIX stdin disconnect handling.
- [x] All available Node test scripts, selected Chromium live regression tests, 200 MB / 380,000 packet import (W2UI double) and new stability tests passed locally.
- [ ] Real W2UI/Wasmoon dependency gate and reference-machine performance; not verified locally.
- [ ] Multi-hour WebSocket/WSS, true peak memory measurements, real industrial captures, Windows stdin disconnect behavior.
- [ ] Review dependencies, final name and project license; owner approval before publication.

# RC22 release readiness

- [x] Searchable registered field catalog and expert overview with direct filter actions; targeted browser and core tests.
- [x] Synthetic 200 MB / 380,000 record import under 5 s with W2UI test double.
- [ ] Real W2UI browser integration and 200 MB performance on reference hardware (network blocked in test environment).
- [ ] Real industrial capture validation, sustained WebSocket/WSS, complete regression suite and dependency/license/brand approval.
- [ ] Public release owner approval; no release or publication yet.

# RC.2 release readiness

- [x] Feature freeze retained; quick-start help and release documentation.
- [x] Local Node, Lua and browser regression rerun (see TEST-REPORT.md).
- [x] Portable dependency validation workflow with browser/origin matrix and npm offline builder.
- [ ] Confirm the project license before publication. The owner selected PacketExplorer.
- [ ] Run real-library workflow and resolve failures; verify actual screenshots and offline binary.
- [ ] Review exact upstream licenses, example-data rights and security limitations.
- [ ] Publish only after owner approval.

# RC.1 feature freeze — release decision

The candidate is suitable for internal testing, not yet for an unconditional public release.

- [x] Deterministic input hardening checks (50) and prior functional regression suite rerun.
- [x] Offline build tool and mock-only no-network smoke test.
- [ ] Obtain and verify actual upstream W2UI assets and applicable license notices; run offline and online real integration tests.
- [ ] Execute manual release-integration workflow and inspect Windows Chrome/Edge, file://, actual Wasmoon/WASM and real W2UI rendering.
- [ ] Test live WSS and sustained traffic; assess remaining input/resource risks (see SECURITY.md).
- [ ] Decide project license; validate branding and publish only after approval.

# Proposed public-preview release gates

Target: December 31, 2026. A target, not a guarantee or completed release.

## Remaining 0.12/0.13 work

- [x] Fixed-range IR optimization and differential regression tests.
- [x] Restricted native static decoder plans and three-path differential tests.
- [ ] Broader Lua coverage, editable Protocol Designer conversion, isolated execution and audited resource limits.
- [ ] End-to-end large capture and actual Wasmoon comparison benchmarks.

- [x] Source discovery, basic PTP/NTP header and interval monitoring.
- [x] Cross-capture signal matching with corrected time; existing corrected communication timeline.
- [x] Bidirectional range/cursor transfer across Communication Timeline, Signal Timeline and Dashboard. Dashboard displays transferred cursors.
- [ ] Extend shared time navigation to TCP/TRDP plots, packet view and comparison plots; independent cross-capture signal overlays.
- [x] Clock-model and analysis-state persistence in full-capture workspaces (256 MiB ZIP cap); scoped capture restore tested.
- [ ] Large-capture external-reference workspaces, transactional restore, persistent fingerprints and robust source ranking including PTP counter wraps and variable path correction.
- [x] Basic SOME/IP-TP, HTTP chunked framing, clear TLS handshake messages, OPC UA MSG assembly with explicit None assumption.
- [x] Cleartext WebSocket upgrade/framing (no extensions); HTTP dechunked-body export and request-aware HEAD/status framing.
- [ ] HTTP close-delimited bodies, partial captures, more HTTP upgrade edge cases; WebSocket extensions and arbitrary port configuration.
- [x] Selected OPC UA service names from numeric binary encoding IDs.
- [ ] Full OPC UA service types, SecureChannel/OPN chunk handling, security-aware decoding. TLS encrypted handshake decoding is out of current scope.
- [x] Basic IGMP, ARP, DHCPv4, ICMP and LLDP fields.
- [x] IGMP observation explorer with per-group source lists.
- [ ] IGMP membership state and topology overlay; broader protocol options and edge cases.
- [x] Observed TRDP MD multicast repliers; existing confirm analysis.
- [ ] Projected expected repliers, retries, same-IP distinct URI endpoints and real capture regression.
- [x] SACK fields and current ACK covered-byte estimate.
- [ ] Persistent SACK scoreboard, SACK reneging and more complete TCP diagnostics.
- [ ] Expanded Lua dissector API and real Wasmoon regression; document its differences from Wireshark Lua.

- [x] Continuous WebSocket capture with stable capture/packet identity, TCP/IP reassembly and TRDP cycle regression, live plot refresh and workspace roundtrip.
- [ ] Sustained WebSocket load, actual W2UI auto-follow/scroll behavior, WSS, real remote networks and bounded resource testing.

## Must verify before public release

- [ ] Test actual W2UI 2.0.0 and Wasmoon 1.16.0 in Windows Chrome/Edge with file:// and localhost.
- [ ] Regression test common flows: import/cancel, sorting, filter autocomplete, annotations, PCAPNG export and bundle roundtrip, protocol designer and Lua plugins.
- [ ] Real capture tests for TRDP PD/MD and OPC UA; compare decoded data and selected metrics with Wireshark.
- [ ] Memory and timing benchmarks on defined hardware; 100k and 1M packets, export and filter. Do not advertise unmeasured scale claims.
- [ ] Input fuzzing and error handling for malformed captures, ZIP, protocol definitions and Lua scripts.
- [ ] Dependency review, offline asset distribution plan, security/privacy notes.
- [ ] Verify GitHub availability and trademark risks; choose project license and third-party notices.
- [ ] Add screenshots from the actual browser and verify README examples.
- [ ] Run CI on the intended release commit. Tag as public preview, list limitations, attach standalone HTML and demo ZIP.

## Recommended scope

First public release: an honest development preview of the analysis tool, not a promise of Wireshark parity. Defer communication unit testing, CLI/CI automation for customer captures, code generation, replay, and advanced live capture (rolling retention, incremental analyses and remote security) to subsequent releases. The CI in this package tests the analyzer itself, not customer communication requirements.

- [ ] Execute `python tests/wasmoon-live.py` with actual Wasmoon/WASM and network access. The native Lua shim and fake-engine worker tests are not a replacement for this test.
- [ ] Verify the new Lua API sample with real W2UI and file:// on Windows.

## Compiled Lua release gates

- [x] Restricted parser and literal local module smoke tests
- [x] Plugin UI and binary decode smoke test (W2UI mock)
- [ ] Differential field parity with real Wasmoon for supported subset
- [ ] Threat model and resource-bound review; isolate compiled execution as needed
- [ ] Optimize IR into direct JS/native decoders and benchmark realistic end-to-end captures
- [ ] Real W2UI/Wasmoon browser tests and Windows user validation

## RC34 JS gates

- [x] Direct JS core tests and Chromium plugin smoke (W2UI testdouble)
- [x] Active JS 380k-packet synthetic UDP measurement
- [ ] Real W2UI, long-running TCP/live JS, fragment-specific JS and workspace trust behavior in browser
- [ ] Isolated workers/watchdog for arbitrary code (currently trusted-only)

- [x] External RC98 retest: 8/9 passed, seven RC96 failures resolved and RC97 detail UI passed. Mobile settings overflow remains open.
- [ ] External RC99 mobile-only retest.
- [ ] Complete RC99 19-case browser suite on the same build.
